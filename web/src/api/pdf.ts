import { requestJson } from "./client";
import type { SignResponse, VerifyResponse } from "@/types/api";

export async function sign(id: string): Promise<SignResponse> {
  return requestJson<SignResponse>(`/api/files/${id}/sign`, {
    method: "POST",
  });
}

export async function verify(id: string): Promise<VerifyResponse> {
  return requestJson<VerifyResponse>(`/api/files/${id}/verify`);
}
