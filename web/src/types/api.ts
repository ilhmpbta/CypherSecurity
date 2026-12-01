// Type contract first — §3.9

export interface User {
  id: string
  username: string
  publicKey: string
}

export interface ListedFile {
  id: string
  name: string
  size: number
  mimeType: string
  createdAt: string
  ownerId: string
  ownerName: string
}

export interface SharedFile {
  id: string
  name: string
  size: number
  mimeType: string
  createdAt: string
  ownerId: string
  ownerName: string
  shareId: string
}

export interface Message {
  id: string
  subject: string
  body: string
  fromId: string
  fromName: string
  toId: string
  toName: string
  createdAt: string
  readAt: string | null
}

export interface ShareIdentity {
  id: string
  name: string
  publicKey: string
}

export interface ShareInvitation {
  id: string
  fileId: string
  fileName: string
  fromId: string
  fromName: string
  toId: string
  toName: string
  status: 'pending' | 'accepted' | 'revoked'
  createdAt: string
  respondedAt: string | null
  // Enriched on verify:
  shareIdentity?: ShareIdentity
}

export interface VerifySignature {
  algorithm: 'ed25519'
  publicKey: string
  signature: string
  data: string
}

export interface VerifyResponse {
  valid: boolean
  shareIdentity?: ShareIdentity
  fileId?: string
}

export interface SignResponse {
  signature: string
  algorithm: 'ed25519'
  publicKey: string
}