import { requestJson } from './client';
import type { Message } from '@/types/api';

interface ListResponse {
  messages: Message[];
}

export async function listInbox(limit?: number): Promise<Message[]> {
  const url = limit !== undefined ? `/api/messages/inbox?limit=${limit}` : '/api/messages/inbox';
  const res = await requestJson<ListResponse>(url);
  return res.messages ?? [];
}

export async function listSent(limit?: number): Promise<Message[]> {
  const url = limit !== undefined ? `/api/messages/sent?limit=${limit}` : '/api/messages/sent';
  const res = await requestJson<ListResponse>(url);
  return res.messages ?? [];
}

interface SendPayload {
  recipient_username: string;
  subject: string;
  body: string;
  attach_file_ids?: string[];
}

export async function send(payload: SendPayload): Promise<Message> {
  return requestJson<Message>('/api/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function markRead(id: string): Promise<void> {
  await requestJson<void>(`/api/messages/${id}/read`, {
    method: 'PATCH',
  });
}

export async function del(id: string): Promise<void> {
  await requestJson<void>(`/api/messages/${id}`, {
    method: 'DELETE',
  });
}
