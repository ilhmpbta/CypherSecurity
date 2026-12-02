export interface User {
  id: string;
  username: string;
  created_at: string;
}

export interface ListedFile {
  id: string;
  original_name: string;
  content_type: string;
  plaintext_size: number;
  created_at: string;
  pending_requests_count: number;
}

export interface SharedFile {
  id: string;
  original_name: string;
  content_type: string;
  plaintext_size: number;
  created_at: string;
  owner_id: string;
  owner_username: string;
  unlocked_at: string;
}

export interface MessageUser {
  id: string;
  username: string;
}

export interface Message {
  id: string;
  sender: MessageUser;
  recipient: MessageUser;
  subject: string;
  body: string;
  created_at: string;
  read_at: string | null;
}

export interface ShareIdentity {
  id: string;
  username: string;
  fingerprint: string;
}

export interface ShareInvitation {
  id: string;
  file_id: string;
  file_name: string;
  owner: ShareIdentity;
  recipient: ShareIdentity;
  status: "pending" | "approved" | "rejected" | "revoked";
  note: string | null;
  requested_at: string;
  decided_at: string | null;
  delivered_at: string | null;
  imported_at: string | null;
  revoked_at: string | null;
  recipient_accepted_at: string | null;
}

export interface VerifySignature {
  valid: boolean;
  reason: "content_modified" | "unknown_signer" | null;
  signer: { user_id: string; username: string; fingerprint: string };
  signed_at: string;
  certificate: {
    subject: string;
    issuer: string;
    serial: string;
    not_before: string;
    not_after: string;
  };
}

export interface VerifyResponse {
  file_id: string;
  signed: boolean;
  valid: boolean;
  reason: "content_modified" | "unknown_signer" | "no_signature" | null;
  signatures: VerifySignature[];
}

export interface SignResponse {
  id: string;
  original_name: string;
  content_type: string;
  plaintext_size: number;
  signatures: {
    valid: boolean;
    signer_id: string;
    signed_at: string;
    reason: string | null;
    certificate_subject: string | null;
    certificate_expires_at: string | null;
  }[];
}
