import { requestJson, request } from "./client";
import type { ListedFile, SharedFile } from "@/types/api";

interface ListResponse {
  files: ListedFile[];
}

interface SharedListResponse {
  files: SharedFile[];
}

interface FileMetaResponse {
  id: string;
  original_name: string;
  content_type: string;
  plaintext_size: number;
  created_at: string;
}

export async function list(): Promise<ListedFile[]> {
  const res = await requestJson<ListResponse>("/api/files");
  return res.files;
}

export async function listSharedWithMe(): Promise<SharedFile[]> {
  const res = await requestJson<SharedListResponse>("/api/files/shared-with-me");
  return res.files;
}

export async function get(id: string): Promise<ListedFile | SharedFile> {
  // The backend's GET /api/files/{id} returns file metadata for the owner
  // or for a user with an active, imported share. The response shape depends
  // on which path the backend took.
  try {
    const res = await requestJson<any>(`/api/files/${id}`);
    // SharedFile responses include owner_id; ListedFile responses don't.
    if (res.owner_id) {
      return res as SharedFile;
    }
    return res as ListedFile;
  } catch {
    // Fall back to list-based lookup until GET /api/files/{id} lands
    const owned = await list();
    const found = owned.find((f) => f.id === id);
    if (found) return found;
    const shared = await listSharedWithMe();
    const sharedFound = shared.find((f) => f.id === id);
    if (sharedFound) return sharedFound;
    throw new Error(`File ${id} not found`);
  }
}

export async function uploadFile(file: File): Promise<FileMetaResponse> {
  const formData = new FormData();
  formData.append("file", file);
  return requestJson<FileMetaResponse>("/api/files", {
    method: "POST",
    body: formData,
  });
}

export async function downloadFile(id: string): Promise<Blob> {
  const res = await request(`/api/files/${id}/download`, { method: "GET" });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text || `Download failed (${res.status})`);
  }
  return res.blob();
}

export async function deleteFile(id: string): Promise<void> {
  await requestJson(`/api/files/${id}`, { method: "DELETE" });
}
