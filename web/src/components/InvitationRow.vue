<script setup lang="ts">
import { computed } from 'vue'
import type { ShareInvitation } from '@/types/api'

const props = defineProps<{
  invitation: ShareInvitation
  mode: 'recipient' | 'owner'
}>()

const emit = defineEmits<{
  (e: 'accept', id: string): void
  (e: 'decline', id: string): void
  (e: 'unlock', id: string): void
  (e: 'export', id: string): void
  (e: 'revoke', id: string): void
  (e: 'open', fileId: string): void
}>()

const otherParty = computed(() => {
  if (props.mode === 'recipient') return props.invitation.owner?.username || 'Unknown'
  return props.invitation.recipient?.username || 'Unknown'
})

const displayStatus = computed(() => {
  const inv = props.invitation
  if (inv.status === 'revoked') return 'revoked'
  if (inv.status === 'rejected') return 'rejected'
  if (inv.imported_at || (inv.status as string) === 'imported') return 'imported'
  if (inv.status === 'approved') return 'approved'
  if (inv.status === 'pending' && inv.recipient_accepted_at) return 'accepted'
  return 'pending'
})

const showAcceptDecline = computed(() => displayStatus.value === 'pending' && props.mode === 'recipient')
const showUnlock = computed(() => displayStatus.value === 'approved' && props.mode === 'recipient')
const showExportRevoke = computed(() => (displayStatus.value === 'accepted' || displayStatus.value === 'approved') && props.mode === 'owner')
const showOpen = computed(() => displayStatus.value === 'imported')
const showRevoked = computed(() => displayStatus.value === 'revoked')

const statusText = computed(() => {
  if (props.mode === 'recipient') {
    if (displayStatus.value === 'pending') return 'Waiting for you to accept'
    if (displayStatus.value === 'accepted') return `Accepted — waiting for ${otherParty.value} to approve & export key`
    if (displayStatus.value === 'approved') return `Waiting for ${otherParty.value} to send the key file out-of-band`
    if (displayStatus.value === 'imported') return '✓ Unlocked'
    if (displayStatus.value === 'revoked') return `Revoked by ${otherParty.value}`
    if (displayStatus.value === 'rejected') return 'Rejected'
  } else {
    if (displayStatus.value === 'pending') return `Waiting for ${otherParty.value} to accept`
    if (displayStatus.value === 'accepted') return `${otherParty.value} accepted — ready to approve & export .cskey`
    if (displayStatus.value === 'approved') return 'Approved — ready to export .cskey'
    if (displayStatus.value === 'imported') return `Unlocked by ${otherParty.value}`
    if (displayStatus.value === 'revoked') return 'Revoked'
    if (displayStatus.value === 'rejected') return 'Rejected'
  }
  return displayStatus.value
})

const latestTimestamp = computed(() => {
  const inv = props.invitation
  const dates: (string | null)[] = [
    inv.requested_at,
    inv.decided_at,
    inv.delivered_at,
    inv.imported_at,
    inv.revoked_at,
    inv.recipient_accepted_at,
  ]
  const valid = dates.filter((d): d is string => d !== null)
  if (valid.length === 0) return inv.requested_at
  return valid.sort().reverse()[0]
})

function formatRelativeTime(iso: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  const now = new Date()
  const seconds = Math.floor((now.getTime() - d.getTime()) / 1000)
  if (seconds < 60) return 'just now'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}h ago`
  const days = Math.floor(hours / 24)
  if (days < 7) return `${days}d ago`
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
</script>

<template>
  <div class="invitation-row">
    <div class="invitation-main">
      <div class="invitation-file">{{ invitation.file_name }}</div>
      <div class="invitation-meta">
        <span class="invitation-party">{{ otherParty }}</span>
        <span class="invitation-separator">·</span>
        <span class="invitation-time">{{ formatRelativeTime(latestTimestamp) }}</span>
      </div>
      <div v-if="invitation.note" class="invitation-note">{{ invitation.note }}</div>
      <div class="invitation-status">{{ statusText }}</div>
    </div>

    <div class="invitation-actions">
      <button
        v-if="showAcceptDecline"
        class="btn btn-outline"
        @click="emit('accept', invitation.id)"
      >
        Accept
      </button>
      <button
        v-if="showAcceptDecline"
        class="btn btn-outline"
        @click="emit('decline', invitation.id)"
      >
        Decline
      </button>
      <button
        v-else-if="showUnlock"
        class="btn btn-primary"
        @click="emit('unlock', invitation.id)"
      >
        Unlock with .cskey
      </button>
      <button
        v-if="showExportRevoke"
        class="btn btn-primary"
        @click="emit('export', invitation.id)"
      >
        Export .cskey
      </button>
      <button
        v-if="showExportRevoke"
        class="btn btn-danger"
        @click="emit('revoke', invitation.id)"
      >
        Revoke
      </button>
      <button
        v-else-if="showOpen"
        class="btn btn-primary"
        @click="emit('open', invitation.file_id)"
      >
        Open in Drive
      </button>
      <span v-if="showRevoked" class="invitation-revoked">Revoked</span>
    </div>
  </div>
</template>

<style scoped>
.invitation-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1rem;
  border-bottom: 1px solid var(--color-border);
  background: var(--color-bg-input);
}

.invitation-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.invitation-file {
  font-weight: 600;
  color: var(--color-text);
  font-size: 0.9375rem;
}

.invitation-meta {
  display: flex;
  gap: 0.5rem;
  align-items: center;
  font-size: 0.8125rem;
  color: var(--color-text-muted);
}

.invitation-separator {
  margin: 0 0.25rem;
}

.invitation-note {
  font-size: 0.875rem;
  color: var(--color-text-muted);
  font-style: italic;
  margin-top: 0.125rem;
}

.invitation-status {
  font-size: 0.8125rem;
  color: var(--color-text-muted);
  margin-top: 0.125rem;
}

.invitation-actions {
  display: flex;
  gap: 0.5rem;
  align-items: center;
}

.invitation-revoked {
  font-size: 0.8125rem;
  color: var(--color-text-muted);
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
  opacity: 0.5;
  cursor: not-allowed;
}

.btn-outline {
  background: var(--color-bg-input);
  color: var(--color-text);
  border: 1px solid var(--color-border);
}

.btn-outline:hover:not(:disabled) {
  border-color: var(--color-primary);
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
