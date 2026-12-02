<script setup lang="ts">
import type { VerifyResponse } from "@/types/api";

const props = defineProps<{
  result: VerifyResponse;
  isOwner: boolean;
}>()

const emit = defineEmits(["sign"]);

function fingerprintShort(fp: string): string {
  return fp.length > 8 ? fp.slice(0, 8) : fp;
}

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
    });
  } catch {
    return iso;
  }
}

function badgeText(): string {
  if (!props.result) return "Unsigned";
  if (!props.result.signed) return "Unsigned";
  if (props.result.valid) return "✓ Signed";
  return "Invalid";
}

function badgeClass(): string {
  if (!props.result || !props.result.signed) return "badge-neutral";
  if (props.result.valid) return "badge-valid";
  return "badge-invalid";
}

function reasonText(): string | null {
  return props.result.reason ?? null;
}

function signerDisplayName(sig: { username: string; user_id: string; fingerprint: string }): string {
  if (sig.username) return sig.username;
  return 'Unknown signer';
}

function handleSign() {
  emit("sign");
}
</script>

<template>
  <div class="verify-panel">
    <h2>Signatures</h2>

    <div class="badge-row">
      <span :class="badgeClass()">{{ badgeText() }}</span>
    </div>

    <div v-if="reasonText()" class="reason-banner">
      {{ reasonText() }}
    </div>

    <div v-if="result.signatures && result.signatures.length > 0" class="signature-list">
      <div v-for="(sig, idx) in result.signatures" :key="idx" class="signature-item">
        <div class="sig-signer">{{ signerDisplayName(sig.signer) }}</div>
        <div class="sig-fingerprint" :title="sig.signer.fingerprint">
          {{ fingerprintShort(sig.signer.fingerprint) }}
        </div>
        <div class="sig-signed-at">{{ formatDate(sig.signed_at) }}</div>
        <div class="sig-cert" v-if="sig.certificate">
          <div class="sig-cert-label">Certificate:</div>
          <div class="sig-cert-subject">Subject: {{ sig.certificate.subject }}</div>
          <div class="sig-cert-issuer">Issuer: {{ sig.certificate.issuer }}</div>
          <div class="sig-cert-serial">Serial: {{ sig.certificate.serial }}</div>
          <div class="sig-cert-validity">
            Valid: {{ formatDate(sig.certificate.not_before) }} — {{ formatDate(sig.certificate.not_after) }}
          </div>
        </div>
        <div class="sig-cert" v-else>
          <div class="sig-cert-label">Certificate:</div>
          <div class="sig-cert-subject">No certificate available (invalid or corrupted signature)</div>
        </div>
      </div>
    </div>

    <div v-else-if="!result.signed" class="no-signatures">
      No signatures on this document.
    </div>

    <button
      v-if="props.isOwner && !result.signed"
      class="btn btn-primary"
      @click="handleSign"
    >
      Sign PDF
    </button>
  </div>
</template>

<style scoped>
.verify-panel {
  padding: 1.5rem;
  background: var(--color-bg-input);
  border: 1px solid var(--color-border);
  border-radius: 8px;
}

.verify-panel h2 {
  font-size: 1rem;
  color: var(--color-text);
  margin: 0 0 1rem 0;
}

.badge-row {
  display: flex;
  gap: 0.5rem;
  margin-bottom: 0.75rem;
}

.badge-valid {
  padding: 0.25rem 0.75rem;
  border-radius: 4px;
  font-size: 0.875rem;
  font-weight: 500;
  background: #d4edda;
  color: #155724;
}

.badge-invalid {
  padding: 0.25rem 0.75rem;
  border-radius: 4px;
  font-size: 0.875rem;
  font-weight: 500;
  background: #f8d7da;
  color: #721c24;
}

.badge-neutral {
  padding: 0.25rem 0.75rem;
  border-radius: 4px;
  font-size: 0.875rem;
  font-weight: 500;
  background: #e2e3e5;
  color: #383d41;
}

.reason-banner {
  padding: 0.75rem 1rem;
  border-radius: 6px;
  font-size: 0.875rem;
  margin-bottom: 1rem;
  background: #f8d7da;
  color: #721c24;
}

.signature-list {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
  margin-bottom: 1rem;
}

.signature-item {
  padding: 0.75rem;
  background: var(--color-bg-input);
  border: 1px solid var(--color-border);
  border-radius: 6px;
}

.sig-signer {
  font-weight: 500;
  color: var(--color-text);
  margin-bottom: 0.25rem;
}

.sig-fingerprint {
  font-family: monospace;
  font-size: 0.8125rem;
  color: var(--color-text-muted);
  margin-bottom: 0.25rem;
  cursor: help;
}

.sig-signed-at {
  font-size: 0.8125rem;
  color: var(--color-text-muted);
  margin-bottom: 0.5rem;
}

.sig-cert {
  font-size: 0.75rem;
  color: var(--color-text-muted);
}

.sig-cert-label {
  font-weight: 500;
  margin-bottom: 0.25rem;
}

.sig-cert-subject,
.sig-cert-issuer,
.sig-cert-serial,
.sig-cert-validity {
  margin-bottom: 0.125rem;
}

.no-signatures {
  padding: 0.75rem 1rem;
  font-size: 0.875rem;
  color: var(--color-text-muted);
  background: var(--color-bg-input);
  border-radius: 6px;
}

.btn {
  padding: 0.625rem 1rem;
  border-radius: 6px;
  font-size: 0.9375rem;
  font-weight: 500;
  cursor: pointer;
  border: none;
  transition: opacity 0.2s;
}

.btn-primary {
  background: var(--color-primary);
  color: #fff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--color-primary-hover);
}
</style>