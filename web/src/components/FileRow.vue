<script setup lang="ts">
import type { ListedFile, SharedFile } from '@/types/api'
import { useRouter } from 'vue-router'
import { useDriveStore } from '@/stores/drive'
import { useToast } from '@/stores/toast'
import { downloadFile } from '@/api/files'

const props = defineProps<{
  file: ListedFile | SharedFile
  mode: 'owned' | 'shared'
}>()

const router = useRouter()
const driveStore = useDriveStore()
const toast = useToast()

const isPdf = props.file.content_type === 'application/pdf'
const isImage = props.file.content_type.startsWith('image/')

function getIcon(): string {
  if (isPdf) return '📄'
  if (isImage) return '🖼️'
  return '📎'
}

function formatSize(bytes: number): string {
  if (bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`
}

function openFile() {
  router.push(`/drive/${props.file.id}`)
}

async function handleDelete() {
  if (!confirm(`Delete "${props.file.original_name}"?`)) return
  await driveStore.remove(props.file.id)
}

async function handleDownload() {
  const blob = await downloadFile(props.file.id)
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = props.file.original_name
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function handleShare() {
  toast.show('Sharing — coming in next commit')
}
</script>

<template>
  <div class="file-row">
    <div class="file-info">
      <span class="file-icon">{{ getIcon() }}</span>
      <div class="file-details">
        <div class="file-name" @click="openFile" :title="file.original_name">
          {{ file.original_name }}
        </div>
        <div class="file-meta">
          <span>{{ formatSize(file.plaintext_size) }}</span>
          <span>·</span>
          <span>{{ file.content_type }}</span>
        </div>
        <div v-if="mode === 'shared'" class="shared-owner">
          Shared by {{ (file as SharedFile).owner_username }}
        </div>
      </div>
    </div>

    <div class="file-actions">
      <button class="btn btn-outline" @click="openFile" title="Open">Open</button>

      <template v-if="mode === 'shared'">
        <button class="btn btn-outline" @click="handleDownload" title="Download">
          Download
        </button>
      </template>

      <template v-if="mode === 'owned' && (file as ListedFile).pending_requests_count > 0">
        <span class="pending-badge">{{ (file as ListedFile).pending_requests_count }} pending</span>
      </template>

      <template v-else>
        <button
          class="btn btn-outline"
          disabled
          title="Sign PDF — owner only, coming in next commit"
        >
          Sign
        </button>
        <button
          class="btn btn-outline"
          disabled
          title="Verify PDF — coming in next commit"
        >
          Verify
        </button>
        <button class="btn btn-outline" @click="handleShare" title="Share">
          Share
        </button>
        <button class="btn btn-danger" @click="handleDelete" title="Delete">
          Delete
        </button>
      </template>
    </div>
  </div>
</template>

<style scoped>
.file-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1rem;
  border-bottom: 1px solid var(--color-border);
  background: var(--color-bg-input);
}

.file-row:last-child {
  border-bottom: none;
}

.file-info {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  flex: 1;
}

.file-icon {
  font-size: 1.5rem;
}

.file-details {
  display: flex;
  flex-direction: column;
}

.file-name {
  font-weight: 500;
  color: var(--color-text);
  cursor: pointer;
}

.file-name:hover {
  text-decoration: underline;
  color: var(--color-primary);
}

.file-meta {
  font-size: 0.8125rem;
  color: var(--color-text-muted);
}

.file-actions {
  display: flex;
  gap: 0.5rem;
  align-items: center;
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

.btn-danger {
  background: var(--color-danger);
  color: #fff;
}

.btn-danger:hover:not(:disabled) {
  opacity: 0.9;
}
</style>