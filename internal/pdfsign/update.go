package pdfsign

import (
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	SubFilterPkcs7Detached = "/adbe.pkcs7.detached"
	ContentsHexSize        = 32768 // 16 KiB raw = 32768 hex characters
)

var (
	ErrInvalidPDF      = errors.New("pdfsign: invalid or malformed PDF")
	ErrNoRoot          = errors.New("pdfsign: PDF catalog (/Root) not found")
	ErrSignatureFailed = errors.New("pdfsign: signature operation failed")
)

// Precompiled regexes for PDF structure parsing
var (
	reRoot   = regexp.MustCompile(`/Root\s+(\d+)\s+(\d+)\s+R`)
	rePrev   = regexp.MustCompile(`/Prev\s+(\d+)`)
	rePages  = regexp.MustCompile(`/Pages\s+(\d+)\s+(\d+)\s+R`)
	reObj    = regexp.MustCompile(`(?m)(?:^|[\r\n])\s*(\d+)\s+\d+\s+obj`)
	reFields = regexp.MustCompile(`/Fields\s*\[([^\]]*)\]`)
)

// IncrementalUpdateResult holds the result of appending an incremental signature update.
type IncrementalUpdateResult struct {
	UpdatedPDF     []byte
	ContentsOffset int64
	ContentsLength int64
}

// FindStartXref locates the byte offset of the last startxref keyword in the PDF.
func FindStartXref(data []byte) (int64, error) {
	idx := bytes.LastIndex(data, []byte("startxref"))
	if idx == -1 {
		return 0, fmt.Errorf("%w: startxref not found", ErrInvalidPDF)
	}

	rest := bytes.TrimSpace(data[idx+9:])
	endIdx := bytes.IndexAny(rest, " \t\r\n")
	if endIdx != -1 {
		rest = rest[:endIdx]
	}

	offset, err := strconv.ParseInt(string(rest), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid startxref offset: %v", ErrInvalidPDF, err)
	}

	if offset < 0 || offset >= int64(len(data)) {
		return 0, fmt.Errorf("%w: startxref offset out of range: %d", ErrInvalidPDF, offset)
	}

	return offset, nil
}

// ParseTrailer extracts the /Root object reference and optional /Prev offset from the trailer.
// It first tries to find a traditional trailer dictionary. If not found, it attempts
// to parse a cross-reference stream (PDF 1.5+) at the startXref offset.
func ParseTrailer(data []byte, startXref int64) (rootObjNum int, rootGenNum int, prevOffset int64, err error) {
	if startXref < 0 || startXref >= int64(len(data)) {
		return 0, 0, 0, fmt.Errorf("%w: xref offset out of bounds", ErrInvalidPDF)
	}

	// First, try traditional trailer parsing
	searchStart := startXref
	if searchStart > 1024 {
		searchStart = startXref - 1024
	}
	if searchStart < 0 {
		searchStart = 0
	}

	trailerBytes := data[searchStart:]
	tIdx := bytes.Index(trailerBytes, []byte("trailer"))
	if tIdx != -1 {
		dictBytes := trailerBytes[tIdx+7:]
		rootMatch := reRoot.FindSubmatch(dictBytes)
		if len(rootMatch) == 3 {
			rootObjNum, _ = strconv.Atoi(string(rootMatch[1]))
			rootGenNum, _ = strconv.Atoi(string(rootMatch[2]))
		}

		prevMatch := rePrev.FindSubmatch(dictBytes)
		if len(prevMatch) == 2 {
			prevOffset, _ = strconv.ParseInt(string(prevMatch[1]), 10, 64)
		}
	}

	if rootObjNum == 0 {
		rootMatch := reRoot.FindSubmatch(data)
		if len(rootMatch) == 3 {
			rootObjNum, _ = strconv.Atoi(string(rootMatch[1]))
			rootGenNum, _ = strconv.Atoi(string(rootMatch[2]))
		}
	}

	// If traditional parsing didn't find /Root, try cross-reference stream parsing
	if rootObjNum == 0 {
		rootObjNum, rootGenNum, prevOffset, err = parseXRefStream(data, startXref)
		if err != nil && rootObjNum == 0 {
			return 0, 0, 0, ErrNoRoot
		}
	}

	if rootObjNum == 0 {
		return 0, 0, 0, ErrNoRoot
	}

	return rootObjNum, rootGenNum, prevOffset, nil
}

// parseXRefStream attempts to parse a cross-reference stream (PDF 1.5+) at the given offset.
func parseXRefStream(data []byte, startXref int64) (rootObjNum int, rootGenNum int, prevOffset int64, err error) {
	// The startXref should point to a stream object with /Type /XRef
	// Format: <objNum> <genNum> obj ... stream ... endstream endobj
	if startXref >= int64(len(data)) {
		return 0, 0, 0, fmt.Errorf("%w: xref offset out of bounds", ErrInvalidPDF)
	}

	// Find the object header at or after startXref
	// Look for pattern: <objNum> <genNum> obj
	objHeaderPattern := regexp.MustCompile(`(?m)(?:^|[
])\s*(\d+)\s+(\d+)\s+obj`)
	searchData := data[startXref:]
	if len(searchData) > 200 {
		searchData = searchData[:200]
	}
	match := objHeaderPattern.FindSubmatch(searchData)
	if len(match) != 3 {
		return 0, 0, 0, fmt.Errorf("no object header found at xref offset")
	}

	_, _ = strconv.Atoi(string(match[1]))
	_, _ = strconv.Atoi(string(match[2]))

	// Find the stream dictionary
	streamStart := startXref + int64(match[0][1]-match[0][0]) + int64(len(match[0]))
	if streamStart >= int64(len(data)) {
		return 0, 0, 0, fmt.Errorf("stream start out of bounds")
	}

	// Find the stream dictionary (between obj and stream)
	streamKeyword := []byte("stream")
	streamIdx := bytes.Index(data[streamStart:], streamKeyword)
	if streamIdx == -1 {
		return 0, 0, 0, fmt.Errorf("stream keyword not found")
	}
	streamDictEnd := streamStart + int64(streamIdx)
	streamDict := data[streamStart:streamDictEnd]

	// Check if this is an XRef stream (/Type /XRef)
	typeXRefPattern := regexp.MustCompile(`/Type\s*/XRef\b`)
	if !typeXRefPattern.Match(streamDict) {
		return 0, 0, 0, fmt.Errorf("not an XRef stream")
	}

	// Parse the stream dictionary for /Prev, /Root, /Size, /Filter, /Length
	var filter []byte
	length := int64(0)

	filterMatch := regexp.MustCompile(`/Filter\s*(?:/(\w+)|\[([^\]]+)\])`).FindSubmatch(streamDict)
	if len(filterMatch) >= 2 && len(filterMatch[1]) > 0 {
		filter = []byte("/" + string(filterMatch[1]))
	} else if len(filterMatch) >= 3 && len(filterMatch[2]) > 0 {
		filter = []byte("/" + string(filterMatch[2]))
	}

	lengthMatch := regexp.MustCompile(`/Length\s+(\d+)`).FindSubmatch(streamDict)
	if len(lengthMatch) == 2 {
		length, _ = strconv.ParseInt(string(lengthMatch[1]), 10, 64)
	}

	// Get stream data
	streamDataStart := streamDictEnd + int64(len("stream"))
	// Skip whitespace after "stream"
	for streamDataStart < int64(len(data)) && (data[streamDataStart] == '\n' || data[streamDataStart] == '\r') {

		streamDataStart++
	}
	streamDataEnd := streamDataStart + length
	if streamDataEnd > int64(len(data)) {
		streamDataEnd = int64(len(data))
	}
	streamContent := data[streamDataStart:streamDataEnd]

	// Decompress if needed
	if bytes.Contains(filter, []byte("FlateDecode")) {
		decompressed, err := flateDecompress(streamContent)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("flate decompress failed: %w", err)
		}
		streamContent = decompressed
	}

	// Parse trailer dictionary from stream content
	// The stream content contains the xref entries followed by the trailer dictionary
	trailerIdx := bytes.Index(streamContent, []byte("trailer"))
	if trailerIdx == -1 {
		// Try to find /Root and /Prev directly in stream content
		rootMatch := reRoot.FindSubmatch(streamContent)
		if len(rootMatch) == 3 {
			rootObjNum, _ = strconv.Atoi(string(rootMatch[1]))
			rootGenNum, _ = strconv.Atoi(string(rootMatch[2]))
		}
		prevMatch := rePrev.FindSubmatch(streamContent)
		if len(prevMatch) == 2 {
			prevOffset, _ = strconv.ParseInt(string(prevMatch[1]), 10, 64)
		}
		return rootObjNum, rootGenNum, prevOffset, nil
	}

	dictBytes := streamContent[trailerIdx+7:]
	rootMatch := reRoot.FindSubmatch(dictBytes)
	if len(rootMatch) == 3 {
		rootObjNum, _ = strconv.Atoi(string(rootMatch[1]))
		rootGenNum, _ = strconv.Atoi(string(rootMatch[2]))
	}

	prevMatch := rePrev.FindSubmatch(dictBytes)
	if len(prevMatch) == 2 {
		prevOffset, _ = strconv.ParseInt(string(prevMatch[1]), 10, 64)
	}

	return rootObjNum, rootGenNum, prevOffset, nil
}

// flateDecompress decompresses FlateDecode (zlib) data.
func flateDecompress(data []byte) ([]byte, error) {
	// Skip zlib header (2 bytes) if present
	if len(data) >= 2 && (data[0] == 0x78 && (data[1] == 0x01 || data[1] == 0x9c || data[1] == 0xda)) {
		data = data[2:]
	}
	// Skip adler32 checksum (4 bytes) at end if present
	if len(data) >= 4 {
		data = data[:len(data)-4]
	}

	reader := flate.NewReader(bytes.NewReader(data))
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	return decompressed, nil
}

// FindMaxObjNum scans the PDF for all object definitions (N M obj) to find the highest object number.
func FindMaxObjNum(data []byte) (int, error) {
	matches := reObj.FindAllSubmatch(data, -1)
	maxNum := 0
	for _, m := range matches {
		if len(m) == 2 {
			if n, err := strconv.Atoi(string(m[1])); err == nil {
				if n > maxNum {
					maxNum = n
				}
			}
		}
	}
	if maxNum == 0 {
		return 0, fmt.Errorf("%w: no objects found", ErrInvalidPDF)
	}
	return maxNum, nil
}

// ExtractPagesRef parses the /Pages reference from the Catalog object or defaults to "2 0 R".
func ExtractPagesRef(data []byte, rootObjNum int) string {
	// Search for catalog object in data using robust object header matching
	objHeaderPattern := regexp.MustCompile(fmt.Sprintf(`(?m)(?:^|[\r\n])\s*%d\s+\d+\s+obj`, rootObjNum))
	loc := objHeaderPattern.FindIndex(data)
	if loc == nil {
		return "2 0 R"
	}

	searchScope := data[loc[0]:]
	if len(searchScope) > 4096 {
		searchScope = searchScope[:4096]
	}

	match := rePages.FindSubmatch(searchScope)
	if len(match) == 3 {
		return fmt.Sprintf("%s %s R", match[1], match[2])
	}
	return "2 0 R"
}

// ExtractExistingFields gathers existing /Fields array contents from the PDF and determines signature count.
func ExtractExistingFields(data []byte) (existingFieldsStr string, sigCount int) {
	sigCount = bytes.Count(data, []byte("/FT /Sig"))
	var allFields []string
	seen := make(map[string]bool)
	matches := reFields.FindAll(data, -1)
	for _, match := range matches {
		s := string(match)
		openIdx := strings.Index(s, "[")
		closeIdx := strings.LastIndex(s, "]")
		if openIdx != -1 && closeIdx != -1 && closeIdx > openIdx {
			inner := strings.TrimSpace(s[openIdx+1 : closeIdx])
			if inner != "" {
				for _, f := range strings.Fields(inner) {
					if !seen[f] {
						seen[f] = true
						allFields = append(allFields, f)
					}
				}
			}
		}
	}
	if len(allFields) > 0 {
		return strings.Join(allFields, " "), sigCount
	}
	return "", sigCount
}

// WidgetConfig configures an optional visible signature widget annotation.
type WidgetConfig struct {
	SignerName string
	SignDate   string
	Rect       []float64 // [x1 y1 x2 y2], default [50 700 200 720]
}

// IncrementalUpdate appends a new signature revision to the PDF.
// When a non-empty WidgetConfig.SignerName is provided, a visible widget
// annotation with an appearance stream is added to the signature field.
func IncrementalUpdate(orig []byte, opts ...WidgetConfig) ([]byte, error) {
	if !bytes.HasPrefix(orig, []byte("%PDF-")) {
		return nil, fmt.Errorf("%w: missing %%PDF- header", ErrInvalidPDF)
	}

	prevStartXref, err := FindStartXref(orig)
	if err != nil {
		return nil, err
	}

	rootObjNum, rootGenNum, _, err := ParseTrailer(orig, prevStartXref)
	if err != nil {
		return nil, err
	}

	maxObj, err := FindMaxObjNum(orig)
	if err != nil {
		return nil, err
	}

	sigFieldObjID := maxObj + 1
	sigDictObjID := maxObj + 2
	acroFormObjID := maxObj + 3

	visible := len(opts) > 0 && opts[0].SignerName != ""
	var appearanceStreamObjID int
	if visible {
		appearanceStreamObjID = maxObj + 4
	}

	pagesRef := ExtractPagesRef(orig, rootObjNum)
	existingFields, sigCount := ExtractExistingFields(orig)
	sigName := fmt.Sprintf("Signature%d", sigCount+1)

	var buf bytes.Buffer
	buf.Write(orig)

	if !bytes.HasSuffix(orig, []byte("\n")) && !bytes.HasSuffix(orig, []byte("\r\n")) {
		buf.WriteByte('\n')
	}

	// 1. Signature Field Object (/Annot /Widget /FT /Sig)
	sigFieldOffset := int64(buf.Len())
	var sigFieldObjStr string
	if visible {
		rect := "[50 700 200 720]"
		if len(opts[0].Rect) == 4 {
			rect = fmt.Sprintf("[%g %g %g %g]", opts[0].Rect[0], opts[0].Rect[1], opts[0].Rect[2], opts[0].Rect[3])
		}
		sigFieldObjStr = fmt.Sprintf(
			"%d 0 obj\n<<\n  /Type /Annot\n  /Subtype /Widget\n  /FT /Sig\n  /T (%s)\n  /V %d 0 R\n  /Rect %s\n  /AP << /N %d 0 R >>\n  /F 4\n>>\nendobj\n",
			sigFieldObjID, sigName, sigDictObjID, rect, appearanceStreamObjID,
		)
	} else {
		sigFieldObjStr = fmt.Sprintf(
			"%d 0 obj\n<<\n  /Type /Annot\n  /Subtype /Widget\n  /FT /Sig\n  /T (%s)\n  /V %d 0 R\n  /Rect [0 0 0 0]\n  /F 4\n>>\nendobj\n",
			sigFieldObjID, sigName, sigDictObjID,
		)
	}
	buf.WriteString(sigFieldObjStr)

	// 2. Signature Dictionary Object (/Type /Sig)
	sigDictOffset := int64(buf.Len())
	placeholderByteRange := "[ 0000000000 0000000000 0000000000 0000000000 ]"
	contentsPlaceholder := strings.Repeat("0", ContentsHexSize)

	sigDictObjStr := fmt.Sprintf(
		"%d 0 obj\n<<\n  /Type /Sig\n  /Filter /Adobe.PPKLite\n  /SubFilter %s\n  /ByteRange %s\n  /Contents <%s>\n>>\nendobj\n",
		sigDictObjID, SubFilterPkcs7Detached, placeholderByteRange, contentsPlaceholder,
	)
	buf.WriteString(sigDictObjStr)

	// 3. AcroForm Object (preserving prior fields if any)
	acroFormOffset := int64(buf.Len())
	var fieldsEntry string
	if existingFields != "" {
		fieldsEntry = fmt.Sprintf("[ %s %d 0 R ]", existingFields, sigFieldObjID)
	} else {
		fieldsEntry = fmt.Sprintf("[ %d 0 R ]", sigFieldObjID)
	}

	acroFormObjStr := fmt.Sprintf(
		"%d 0 obj\n<<\n  /Fields %s\n  /SigFlags 3\n>>\nendobj\n",
		acroFormObjID, fieldsEntry,
	)
	buf.WriteString(acroFormObjStr)

	var appearanceStreamOffset int64
	if visible {
		// 3b. Appearance Stream Object for visible widget
		appearanceStreamOffset = int64(buf.Len())
		streamText := fmt.Sprintf("BT /F1 10 Tf 5 5 Td (Signed by %s on %s) Tj ET", opts[0].SignerName, opts[0].SignDate)
		streamContent := []byte(streamText)
		appearanceStreamObjStr := fmt.Sprintf(
			"%d 0 obj\n<<\n  /Type /XObject\n  /Subtype /Form\n  /BBox [0 0 150 20]\n  /FormType 1\n  /Matrix [1 0 0 1 0 0]\n  /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>\n  /Length %d\n>>\nstream\n%s\nendstream\nendobj\n",
			appearanceStreamObjID, len(streamContent), streamText,
		)
		buf.WriteString(appearanceStreamObjStr)
	}

	// 4. Updated Catalog Object (/Root)
	catalogOffset := int64(buf.Len())
	catalogObjStr := fmt.Sprintf(
		"%d %d obj\n<<\n  /Type /Catalog\n  /Pages %s\n  /AcroForm %d 0 R\n>>\nendobj\n",
		rootObjNum, rootGenNum, pagesRef, acroFormObjID,
	)
	buf.WriteString(catalogObjStr)

	xrefTableOffset := int64(buf.Len())

	// Build Xref section
	buf.WriteString("xref\n")
	fmt.Fprintf(&buf, "%d 1\n", rootObjNum)
	fmt.Fprintf(&buf, "%010d 00000 n \n", catalogOffset)

	if visible {
		fmt.Fprintf(&buf, "%d 4\n", sigFieldObjID)
		fmt.Fprintf(&buf, "%010d 00000 n \n", sigFieldOffset)
		fmt.Fprintf(&buf, "%010d 00000 n \n", sigDictOffset)
		fmt.Fprintf(&buf, "%010d 00000 n \n", acroFormOffset)
		fmt.Fprintf(&buf, "%010d 00000 n \n", appearanceStreamOffset)
	} else {
		fmt.Fprintf(&buf, "%d 3\n", sigFieldObjID)
		fmt.Fprintf(&buf, "%010d 00000 n \n", sigFieldOffset)
		fmt.Fprintf(&buf, "%010d 00000 n \n", sigDictOffset)
		fmt.Fprintf(&buf, "%010d 00000 n \n", acroFormOffset)
	}

	var newSize int
	if visible {
		newSize = appearanceStreamObjID + 1
	} else {
		newSize = acroFormObjID + 1
	}
	trailerStr := fmt.Sprintf(
		"trailer\n<<\n  /Size %d\n  /Root %d %d R\n  /Prev %d\n>>\nstartxref\n%d\n%%%%EOF\n",
		newSize, rootObjNum, rootGenNum, prevStartXref, xrefTableOffset,
	)
	buf.WriteString(trailerStr)

	updatedPDF := buf.Bytes()

	finalPDF, err := finalizeByteRange(updatedPDF)
	if err != nil {
		return nil, err
	}

	return finalPDF, nil
}

// finalizeByteRange computes the exact ByteRange over the latest incremental PDF bytes and updates the placeholder.
func finalizeByteRange(pdfBytes []byte) ([]byte, error) {
	brMarker := []byte("/ByteRange ")
	idx := bytes.LastIndex(pdfBytes, brMarker)
	if idx == -1 {
		return nil, fmt.Errorf("%w: /ByteRange not found in generated PDF", ErrInvalidPDF)
	}

	startBr := idx + len(brMarker) // points to '['
	searchWindow := 60
	if startBr+searchWindow > len(pdfBytes) {
		searchWindow = len(pdfBytes) - startBr
	}
	endRel := bytes.Index(pdfBytes[startBr:startBr+searchWindow], []byte("]"))
	if endRel == -1 {
		return nil, fmt.Errorf("%w: malformed /ByteRange array", ErrInvalidPDF)
	}
	endBr := startBr + endRel

	contentsMarker := []byte("/Contents <")
	cIdx := bytes.LastIndex(pdfBytes, contentsMarker)
	if cIdx == -1 {
		return nil, fmt.Errorf("%w: /Contents < not found in generated PDF", ErrInvalidPDF)
	}

	contentsStartHex := int64(cIdx + len(contentsMarker))

	closeAngle := bytes.Index(pdfBytes[contentsStartHex:], []byte(">"))
	if closeAngle == -1 {
		return nil, fmt.Errorf("%w: /Contents closing '>' not found", ErrInvalidPDF)
	}
	contentsEndHex := contentsStartHex + int64(closeAngle)
	fileEnd := int64(len(pdfBytes))

	off1 := int64(0)
	len1 := contentsStartHex
	off2 := contentsEndHex
	len2 := fileEnd - contentsEndHex

	newByteRangeStr := fmt.Sprintf("[ %010d %010d %010d %010d ]", off1, len1, off2, len2)
	placeholderStr := string(pdfBytes[startBr : endBr+1])

	if len(newByteRangeStr) != len(placeholderStr) {
		return nil, fmt.Errorf("pdfsign: byte range string length mismatch: got %d, expected %d", len(newByteRangeStr), len(placeholderStr))
	}

	copy(pdfBytes[startBr:endBr+1], []byte(newByteRangeStr))

	return pdfBytes, nil
}

// ComputeByteRange parses the finalized PDF bytes and returns the 4-element ByteRange [off1, len1, off2, len2] for the latest signature.
func ComputeByteRange(pdfBytes []byte) ([4]int64, error) {
	ranges, err := ComputeAllByteRanges(pdfBytes)
	if err != nil {
		return [4]int64{}, err
	}
	if len(ranges) == 0 {
		return [4]int64{}, fmt.Errorf("%w: /ByteRange not found", ErrInvalidPDF)
	}
	return ranges[len(ranges)-1], nil
}

// ComputeAllByteRanges parses all /ByteRange occurrences in the PDF for multi-signature inspection.
func ComputeAllByteRanges(pdfBytes []byte) ([][4]int64, error) {
	brMarker := []byte("/ByteRange ")
	var results [][4]int64

	searchOffset := 0
	for {
		idx := bytes.Index(pdfBytes[searchOffset:], brMarker)
		if idx == -1 {
			break
		}
		actualIdx := searchOffset + idx
		startBr := actualIdx + len(brMarker)
		searchWindow := 60
		if startBr+searchWindow > len(pdfBytes) {
			searchWindow = len(pdfBytes) - startBr
		}
		endRel := bytes.Index(pdfBytes[startBr:startBr+searchWindow], []byte("]"))
		if endRel == -1 {
			searchOffset = startBr
			continue
		}
		endBr := startBr + endRel
		sub := string(pdfBytes[startBr:endBr])
		sub = strings.TrimPrefix(sub, "[")
		parts := strings.Fields(sub)
		if len(parts) == 4 {
			var br [4]int64
			valid := true
			for i := 0; i < 4; i++ {
				val, err := strconv.ParseInt(parts[i], 10, 64)
				if err != nil {
					valid = false
					break
				}
				br[i] = val
			}
			if valid {
				results = append(results, br)
			}
		}
		searchOffset = endBr + 1
	}

	if len(results) == 0 {
		return nil, fmt.Errorf("%w: no valid /ByteRange found", ErrInvalidPDF)
	}
	return results, nil
}

// InjectSignature injects hex-encoded signature bytes into the latest /Contents slot without changing file size or offsets.
func InjectSignature(pdfBytes []byte, sigBytes []byte) ([]byte, error) {
	contentsMarker := []byte("/Contents <")
	cIdx := bytes.LastIndex(pdfBytes, contentsMarker)
	if cIdx == -1 {
		return nil, fmt.Errorf("%w: /Contents < not found", ErrInvalidPDF)
	}

	startHex := cIdx + len(contentsMarker)
	closeAngle := bytes.Index(pdfBytes[startHex:], []byte(">"))
	if closeAngle == -1 {
		return nil, fmt.Errorf("%w: /Contents closing '>' not found", ErrInvalidPDF)
	}
	endHex := startHex + closeAngle
	slotSize := endHex - startHex

	hexSig := fmt.Sprintf("%x", sigBytes)
	if int64(len(hexSig)) > int64(slotSize) {
		return nil, fmt.Errorf("pdfsign: signature too large for 16 KiB slot (%d > %d hex chars)", len(hexSig), slotSize)
	}

	paddedHex := fmt.Sprintf("%-*s", slotSize, hexSig)
	paddedHex = strings.ReplaceAll(paddedHex, " ", "0")

	out := make([]byte, len(pdfBytes))
	copy(out, pdfBytes)
	copy(out[startHex:endHex], []byte(paddedHex))

	return out, nil
}
