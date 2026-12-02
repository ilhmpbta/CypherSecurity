<script setup lang="ts">
import { onMounted, ref, computed } from 'vue'
import { useSentStore } from '@/stores/sent'
import { useToast } from '@/stores/toast'
import { useRouter } from 'vue-router'
import InvitationRow from '@/components/InvitationRow.vue'
import type { Message } from '@/types/api'
import type { ShareInvitation } from '@/types/api'

const store = useSentStore()
const toast = useToast()
const router = useRouter()

const tab = ref<'all' | 'messages' | 'invitations'>('all')
const expandedMessageId = ref<string | null>(null)

const messages = computed(() => store.messages)
const invitations = computed(() => store.invitations)

const merged = computed(() => {
  const items: { type: 'message' | 'invitation'; timestamp: string; data: Message | ShareInvitation }[] = []
  for (const m of messages.value) {
    items.push({ type: 'message', timestamp: m.created_at, data: m })
  }
  for (const inv of invitations.value) {
    items.push({ type: 'invitation', timestamp: latestTimestamp(inv), data: inv })
  }
  return items.sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1))
})

function latestTimestamp(inv: ShareInvitation): string {
  const dates: string[] = [
    inv.requested_at,
    inv.decided_at ?? '',
    inv.delivered_at ?? '',
    inv.imported_at ?? '',
    inv.revoked_at ?? '',
    inv.recipient_accepted_at ?? '',
  ].filter(Boolean)
  return dates.length > 0 ? dates.sort().reverse()[0] : inv.requested_at
}

function formatRelativeTime(iso: string): string {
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

function bodyExcerpt(body: string, len = 90): string {
  if (body.length <= len) return body
  return body.slice(0, len) + '…'
}

function filteredItems() {
  if (tab.value === 'messages') return merged.value.filter((i) => i.type === 'message')
  if (tab.value === 'invitations') return merged.value.filter((i) => i.type === 'invitation')
  return merged.value
}

function getExpandedMessage(): Message | null {
  if (!expandedMessageId.value) return null
  return messages.value.find((m) => m.id === expandedMessageId.value) ?? null
}

function toggleMessage(message: Message) {
  expandedMessageId.value = expandedMessageId.value === message.id ? null : message.id
}

async function handleExport(id: string) {
  try {
    const { blob, filename } = await store.exportKey(id)
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    toast.show('Key exported')
  } catch {
    toast.show('Failed to export key')
  }
}

async function handleRevoke(id: string) {
  if (!confirm('Revoke this invitation?')) return
  try {
    await store.revoke(id)
    toast.show('Invitation revoked')
  } catch {
    toast.show('Failed to revoke invitation')
  }
}

async function handleDel(id: string) {
  try {
    await store.del(id)
    toast.show('Message deleted')
  } catch {
    toast.show('Failed to delete message')
  }
}

function handleOpen(fileId: string) {
  router.push(`/drive/${fileId}`)
}

onMounted(async () => {
  try {
    await store.fetchAll()
  } catch {
    // error is surfaced via store.error
  }
})
</script>

<template>
  <div class="sent-view">
    <div class="view-header">
      <h1>Sent</h1>
      <div class="tabs">
        <button class="tab" :class="{ active: tab === 'all' }" @click="tab = 'all'">All</button>
        <button class="tab" :class="{ active: tab === 'messages' }" @click="tab = 'messages'">Messages</button>
        <button class="tab" :class="{ active: tab === 'invitations' }" @click="tab = 'invitations'">Invitations</button>
      </div>
    </div>

    <div v-if="store.loading" class="loading">Loading…</div>

    <div v-if="store.error" class="error-banner">{{ store.error }}</div>

    <div class="item-list">
      <div
        v-if="!store.loading && !store.error && filteredItems().length === 0"
        class="empty-state"
      >
        <p>No items yet.</p>
      </div>

      <div
        v-else-if="!store.loading && !store.error"
        v-for="item in filteredItems()"
        :key="item.type + '-' + (item.data as any).id"
        class="item-row"
      >
        <div v-if="item.type === 'message'" class="message-row" @click="toggleMessage(item.data as Message)">
          <div class="message-main">
            <div class="message-subject">{{ (item.data as Message).subject }}</div>
            <div class="message-meta">
              <span class="message-party">To: {{ (item.data as Message).recipient?.username || 'Unknown' }}</span>
              <span class="message-separator">·</span>
              <span class="message-time">{{ formatRelativeTime((item.data as Message).created_at) }}</span>
            </div>
            <div class="message-body">{{ bodyExcerpt((item.data as Message).body) }}</div>
          </div>
          <button class="btn btn-danger btn-sm" @click.stop="handleDel((item.data as Message).id)">Delete</button>
        </div>

        <InvitationRow
          v-else-if="item.type === 'invitation'"
          :invitation="item.data as ShareInvitation"
          mode="owner"
          @export="handleExport"
          @revoke="handleRevoke"
          @open="handleOpen"
        />
      </div>
    </div>

    <div v-if="expandedMessageId" class="message-detail-panel">
      <button class="btn btn-outline" @click="expandedMessageId = null">Close</button>
      <div class="message-detail">
        <div class="message-detail-field">
          <span class="message-detail-label">To:</span>
          <span>{{ getExpandedMessage()?.recipient?.username || 'Unknown' }}</span>
        </div>
        <div class="message-detail-field">
          <span class="message-detail-label">Subject:</span>
          <span>{{ getExpandedMessage()?.subject }}</span>
        </div>
        <div class="message-detail-field">
          <span class="message-detail-label">Sent:</span>
          <span>{{ getExpandedMessage()?.created_at }}</span>
        </div>
        <div class="message-detail-body">
          {{ getExpandedMessage()?.body }}
        </div>
      </div>
    </div>

  </div>
</template>

<style scoped>
.sent-view {
  max-width: 800px;
  margin: 0 auto;
  padding: 1.5rem;
}

.view-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 1.5rem;
}

.view-header h1 {
  font-size: 1.5rem;
  color: var(--color-text);
}

.tabs {
  display: flex;
  gap: 0.5rem;
  border-bottom: 2px solid var(--color-border);
  margin-bottom: 1rem;
}

.tab {
  padding: 0.5rem 1rem;
  border: none;
  background: transparent;
  color: var(--color-text-muted);
  cursor: pointer;
  font-size: 0.9375rem;
  border-bottom: 2px solid transparent;
}

.tab.active {
  color: var(--color-primary);
  border-bottom-color: var(--color-primary);
}

.tab:hover {
  color: var(--color-text);
}

.item-list {
  display: flex;
  flex-direction: column;
}

.item-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1rem;
  border-bottom: 1px solid var(--color-border);
  background: var(--color-bg-input);
}

.message-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1rem;
  border-bottom: 1px solid var(--color-border);
  background: var(--color-bg-input);
}

.message-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.message-subject {
  font-weight: 600;
  color: var(--color-text);
  font-size: 0.9375rem;
}

.message-meta {
  display: flex;
  gap: 0.5rem;
  align-items: center;
  font-size: 0.8125rem;
  color: var(--color-text-muted);
}

.message-separator {
  margin: 0 0.25rem;
}

.message-body {
  font-size: 0.875rem;
  color: var(--color-text-muted);
  margin-top: 0.25rem;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.empty-state {
  padding: 3rem;
  text-align: center;
  color: var(--color-text-muted);
}

.loading {
  padding: 2rem;
  text-align: center;
  color: var(--color-text-muted);
}

.error-banner {
  background: var(--color-danger-light);
  color: var(--color-danger);
  padding: 0.75rem 1rem;
  border-radius: 6px;
  margin-bottom: 1rem;
  font-size: 0.875rem;
}

.btn-sm {
  padding: 0.25rem 0.5rem;
  font-size: 0.75rem;
  margin-left: 0.5rem;
}

.message-detail-panel {
  margin-top: 1.5rem;
  padding: 1rem;
  background: var(--color-bg-input);
  border: 1px solid var(--color-border);
  border-radius: 6px;
}

.message-detail {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}

.message-detail-field {
  display: flex;
  gap: 0.5rem;
  font-size: 0.9375rem;
}

.message-detail-label {
  color: var(--color-text-muted);
  min-width: 60px;
  font-weight: 500;
}

.message-detail-body {
  margin-top: 0.5rem;
  padding: 0.75rem;
  background: var(--color-bg-hover);
  border-radius: 4px;
  white-space: pre-wrap;
  font-size: 0.9375rem;
  color: var(--color-text);
}
</style>
