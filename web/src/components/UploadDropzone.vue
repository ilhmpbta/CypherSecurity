<script setup lang="ts">
import { ref } from 'vue'
import { useDriveStore } from '@/stores/drive'
import { useToast } from '@/stores/toast'

const ACCEPTED_TYPES = [
  'application/pdf',
  'application/msword',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/heic',
  'video/mp4',
  'video/webm',
  'video/quicktime',
]

const MAX_SIZE = 32 * 1024 * 1024 // 32 MB

const driveStore = useDriveStore()
const toast = useToast()

const isDragging = ref(false)
const files = ref<File[]>([])
const uploadError = ref<string | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)

function isAccepted(file: File): boolean {
  return ACCEPTED_TYPES.includes(file.type)
}

function onDrop(e: DragEvent) {
  e.preventDefault()
  isDragging.value = false
  const dropped = Array.from(e.dataTransfer?.files ?? [])
  handleFiles(dropped)
}

function onDragOver(e: DragEvent) {
  e.preventDefault()
  isDragging.value = true
}

function onDragLeave() {
  isDragging.value = false
}

function onFileInput(e: Event) {
  const input = e.target as HTMLInputElement
  const selected = Array.from(input.files ?? [])
  handleFiles(selected)
  input.value = ''
}

function handleFiles(dropped: File[]) {
  uploadError.value = null

  for (const file of dropped) {
    if (!isAccepted(file)) {
      uploadError.value = `"${file.name}" is not a supported file type.`
      return
    }
    if (file.size > MAX_SIZE) {
      uploadError.value = `"${file.name}" exceeds the 32 MB size limit.`
      return
    }
  }

  files.value = [...files.value, ...dropped]
}

function removeFile(index: number) {
  files.value.splice(index, 1)
}

function formatSize(bytes: number): string {
  if (bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`
}

function browseFiles() {
  fileInput.value?.click()
}

async function handleUpload() {
  if (files.value.length === 0) return

  uploadError.value = null

  for (const file of files.value) {
    try {
      await driveStore.upload(file)
    } catch (err: any) {
      uploadError.value = err?.error ?? `Failed to upload "${file.name}".`
      return
    }
  }

  files.value = []
  await driveStore.fetchOwned()
  toast.show('File(s) uploaded successfully')
}</script>

<template>
  <div class="dropzone">
    <div
      class="dropzone-area"
      :class="{ 'drag-over': isDragging }"
      @drop="onDrop"
      @dragover="onDragOver"
      @dragleave="onDragLeave"
    >
      <input
        ref="fileInput"
        type="file"
        multiple
        :accept="ACCEPTED_TYPES.join(',')"
        @change="onFileInput"
        class="hidden"
      />
      <button
        class="btn btn-primary"
        @click="browseFiles"
        :disabled="files.length === 0"
      >
        Browse files
      </button>

      <div v-if="files.length > 0" class="file-list">
        <div v-for="(file, index) in files" :key="index" class="file-item">
          <span class="file-name">{{ file.name }}</span>
          <span class="file-size">{{ formatSize(file.size) }}</span>
          <button class="btn btn-danger" @click="removeFile(index)">×</button>
        </div>
      </div>

      <div v-else class="drop-hint">
        Drag and drop files here, or click to browse
      </div>

      <button class="btn btn-primary" @click="handleUpload" :disabled="files.length === 0">
        Upload
      </button>
    </div>

    <div v-if="uploadError" class="error-banner">{{ uploadError }}</div>

    <div class="dropzone-hint">
      Accepted: PDF, Word, Excel, images (JPEG, PNG, WebP, HEIC), video (MP4, WebM, MOV).
      Max 32 MB per file.
    </div>
  </div>
</template>

<style scoped>
.dropzone {
  max-width: 600px;
  margin: 1rem auto;
}

.dropzone-area {
  border: 2px dashed var(--color-border);
  border-radius: 8px;
  padding: 2rem;
  text-align: center;
  transition: border-color 0.2s, background 0.2s;
}

.dropzone-area.drag-over {
  border-color: var(--color-primary);
  background: #f0f7ff;
}

.dropzone-area button {
  margin-bottom: 1rem;
}

.drop-hint {
  margin-top: 1rem;
  color: var(--color-text-muted);
  font-size: 0.875rem;
}

.file-list {
  margin-top: 1rem;
  text-align: left;
}

.file-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.5rem;
  border: 1px solid var(--color-border);
  border-radius: 4px;
  margin-bottom: 0.5rem;
  background: var(--color-bg-input);
}

.file-name {
  flex: 1;
  font-size: 0.875rem;
  color: var(--color-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.file-size {
  font-size: 0.75rem;
  color: var(--color-text-muted);
  margin: 0 0.5rem;
}

.error-banner {
  background: var(--color-danger-light);
  color: var(--color-danger);
  padding: 0.75rem 1rem;
  border-radius: 6px;
  margin-top: 1rem;
  font-size: 0.875rem;
}

.dropzone-hint {
  margin-top: 0.75rem;
  font-size: 0.75rem;
  color: var(--color-text-muted);
  text-align: center;
}

.hidden {
  display: none;
}

.btn {
  padding: 0.375rem 0.75rem;
  border-radius: 4px;
  font-size: 0.8125rem;
  font-weight: 500;
  cursor: pointer;
  border: none;
  transition: opacity 0.2s;
}

.btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--color-primary);
  color: #fff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--color-primary-hover);
}

.btn-danger {
  background: var(--color-danger);
  color: #fff;
}

.btn-danger:hover:not(:disabled) {
  opacity: 0.9;
}
</style>