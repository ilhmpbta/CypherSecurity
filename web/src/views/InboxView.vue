<script setup lang="ts">
import { onMounted, ref, computed } from 'vue'
import { useInboxStore } from '@/stores/inbox'
import { useToast } from '@/stores/toast'
import { useRouter } from 'vue-router'
import MessageRow from '@/components/MessageRow.vue'
import InvitationRow from '@/components/InvitationRow.vue'
import type { Message } from '@/types/api'
import type { ShareInvitation } from '@/types/api'

const store = useInboxStore()
const toast = useToast()
const router = useRouter()

const tab = ref<'all' | 'messages' | 'invitations'>('all')
const unlockingId = ref<string | null>(null)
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

function filteredItems() {
  if (tab.value === 'messages') return merged.value.filter((i) => i.type === 'message')
  if (tab.value === 'invitations') return merged.value.filter((i) => i.type === 'invitation')
  return merged.value
}

async function handleMessageClick(message: Message) {
  // Only mark as read if not already read
  if (!message.read_at) {
    await store.markRead(message.id)
  }
  // Toggle expanded message panel
  expandedMessageId.value = expandedMessageId.value === message.id ? null : message.id
}

function getExpandedMessage(): Message | null {
  if (!expandedMessageId.value) return null
  return messages.value.find((m) => m.id === expandedMessageId.value) ?? null
}

async function handleAccept(id: string) {
  try {
    await store.accept(id)
    toast.show('Invitation accepted')
  } catch {
    toast.show('Failed to accept invitation')
  }
}

async function handleDecline(id: string) {
  try {
    await store.decline(id)
    toast.show('Invitation declined')
  } catch {
    toast.show('Failed to decline invitation')
  }
}

function handleUnlock(id: string) {
  unlockingId.value = id
  const input = document.getElementById('cskey-file-input') as HTMLInputElement | null
  if (input) {
    input.value = ''
    input.click()
  }
}

async function handleImportFile(id: string, event: Event) {
  const target = event.target as HTMLInputElement
  const file = target.files?.[0]
  if (!file) return
  try {
    await store.unlock(id, file)
    toast.show('File unlocked')
  } catch {
    toast.show('Failed to unlock file')
  } finally {
    unlockingId.value = null
    ;(event.target as HTMLInputElement).value = ''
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
  <div class="inbox-view">
    <div class="view-header">
      <h1>Inbox</h1>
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

      <template v-for="item in filteredItems()" :key="item.type + '-' + (item.data as any).id">
        <MessageRow
          v-if="item.type === 'message'"
          :message="item.data as Message"
          mode="inbox"
          @click="handleMessageClick(item.data as Message)"
        />
        <InvitationRow
          v-else-if="item.type === 'invitation'"
          :invitation="item.data as ShareInvitation"
          mode="recipient"
          @accept="handleAccept"
          @decline="handleDecline"
          @unlock="handleUnlock"
          @open="handleOpen"
        />
      </template>
    </div>

    <div v-if="expandedMessageId" class="message-detail-panel">
      <button class="btn btn-outline" @click="expandedMessageId = null">Close</button>
      <div class="message-detail">
        <div class="message-detail-field">
          <span class="message-detail-label">From:</span>
          <span>{{ getExpandedMessage()?.sender?.username || 'Unknown' }}</span>
        </div>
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

    <input
      id="cskey-file-input"
      type="file"
      accept=".cskey"
      style="display: none"
      @change="(e) => { if (unlockingId) handleImportFile(unlockingId, e) }"
    />
  </div>
</template>

<style scoped>
.inbox-view {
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
