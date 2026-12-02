<script setup lang="ts">
import { computed } from 'vue'
import type { Message } from '@/types/api'

const props = defineProps<{
  message: Message
  mode?: 'inbox' | 'sent'
}>()

const emit = defineEmits<{
  (e: 'click'): void
}>()

const otherParty = computed(() => {
  if (props.mode === 'sent') return props.message.recipient?.username || 'Unknown'
  return props.message.sender?.username || 'Unknown'
})

const isUnread = computed(() => props.message.read_at == null)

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
  if (!body) return ''
  if (body.length <= len) return body
  return body.slice(0, len) + '…'
}

function handleClick() {
  emit('click')
}
</script>

<template>
  <div class="message-row" @click="handleClick" :class="{ unread: isUnread }">
    <div class="message-main">
      <div class="message-subject">{{ message.subject }}</div>
      <div class="message-meta">
        <span class="message-party">{{ otherParty }}</span>
        <span class="message-separator">·</span>
        <span class="message-time">{{ formatRelativeTime(message.created_at) }}</span>
      </div>
      <div class="message-body">{{ bodyExcerpt(message.body) }}</div>
    </div>
    <div v-if="isUnread" class="message-unread">●</div>
  </div>
</template>

<style scoped>
.message-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1rem;
  border-bottom: 1px solid var(--color-border);
  background: var(--color-bg-input);
  cursor: pointer;
  transition: background 0.15s;
}

.message-row:hover {
  background: var(--color-bg-hover);
}

.message-row.unread {
  background: #f0f7ff;
}

.message-row.unread:hover {
  background: #e3f2fd;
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

.message-unread {
  width: 8px;
  height: 8px;
  background: var(--color-primary);
  border-radius: 50%;
  flex-shrink: 0;
  margin-left: 0.75rem;
}
</style>
