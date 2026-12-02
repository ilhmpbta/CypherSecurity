import { requestJson, request } from './client';
import type { ShareInvitation } from '@/types/api';

interface ListResponse {
  shares: ShareInvitation[];
}

export async function listInbox(status?: string): Promise<ShareInvitation[]> {
  const url = status !== undefined ? `/api/shares/inbox?status=${status}` : '/api/shares/inbox';
  const res = await requestJson<ListResponse>(url);
  return res.shares ?? [];
}

export async function listOutgoing(status?: string): Promise<ShareInvitation[]> {
  const url = status !== undefined ? `/api/shares/outgoing?status=${status}` : '/api/shares/outgoing';
  const res = await requestJson<ListResponse>(url);
  return res.shares ?? [];
}



export async function invite(fileId: string, recipientUsername: string, note: string): Promise<ShareInvitation> {
  return requestJson<ShareInvitation>('/api/shares/invite', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_id: fileId, recipient_username: recipientUsername, note }),
  });
}

export async function accept(id: string): Promise<ShareInvitation> {
  return requestJson<ShareInvitation>(`/api/shares/${id}/accept`, {
    method: 'POST',
  });
}

export async function decline(id: string): Promise<ShareInvitation> {
  return requestJson<ShareInvitation>(`/api/shares/${id}/reject`, {
    method: 'POST',
  });
}

export async function generate(id: string): Promise<{ blob: Blob; filename: string }> {
  const res = await request(`/api/shares/${id}/generate`, { method: 'POST' });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(text || `Generate failed (${res.status})`);
  }
  const cd = res.headers.get('Content-Disposition') ?? '';
  const m = cd.match(/filename="([^"]+)"/);
  const filename = m ? m[1] : 'share.cskey';
  const blob = await res.blob();
  return { blob, filename };
}

export async function importBlob(file: File): Promise<ShareInvitation> {
  const arrayBuffer = await file.arrayBuffer();
  return requestJson<ShareInvitation>('/api/shares/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: arrayBuffer,
  });
}

export async function revoke(id: string): Promise<ShareInvitation> {
  return requestJson<ShareInvitation>(`/api/shares/${id}/revoke`, {
    method: 'POST',
  });
}
