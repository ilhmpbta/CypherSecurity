<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { get as getFile, downloadFile } from '@/api/files'
import { sign as signPdf, verify as verifyPdf } from '@/api/pdf'
import { listOutgoing as listOutgoingShares } from '@/api/shares'
import { isReauth } from '@/api/client'
import { useToast } from '@/stores/toast'
import { useAuthStore } from '@/stores/auth'
import VerifyPanel from '@/components/VerifyPanel.vue'
import ReauthModal from '@/components/ReauthModal.vue'
import type { ListedFile, SharedFile, VerifyResponse } from '@/types/api'

const route = useRoute()
const router = useRouter()
const toast = useToast()

const file = ref<ListedFile | SharedFile | null>(null)
const loading = ref(true)
const error = ref<string | null>(null)

const isShared = ref(false)
const ownerUsername = ref('')

const verifyResult = ref<VerifyResponse | null>(null)
const signing = ref(false)
const verifying = ref(false)
const shareHistory = ref<any[]>([])
const loadingShareHistory = ref(false)
const reauthModalRef = ref<InstanceType<typeof ReauthModal> | null>(null)
const authStore = useAuthStore()

function isSharedFile(f: ListedFile | SharedFile): f is SharedFile {
  return (f as SharedFile).owner_id !== undefined;
}

function isPdf() {
  return file.value?.content_type === 'application/pdf'
}

function formatSize(bytes: number): string {
  if (bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`
}

async function fetchFile() {
  loading.value = true
  error.value = null
  try {
    const f = await getFile(route.params.id as string)
    file.value = f

    if (isSharedFile(f)) {
      isShared.value = true
      ownerUsername.value = f.owner_username
    }
  } catch (err: any) {
    error.value = err?.error ?? 'Failed to load file details'
  } finally {
    loading.value = false
  }
}

async function handleDownload() {
  if (!file.value) return
  try {
    const blob = await downloadFile(file.value.id)
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = file.value.original_name
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  } catch (err: any) {
    toast.show(err?.error ?? 'Download failed')
  }
}

function goBack() {
  router.push(isShared.value ? '/drive/shared' : '/drive')
}

async function handleVerify() {
  if (!file.value) return
  verifying.value = true
  try {
    verifyResult.value = await verifyPdf(file.value.id)
  } catch (err: any) {
    toast.show(err?.error ?? 'Verify failed')
  } finally {
    verifying.value = false
  }
}

async function fetchShareHistory() {
  if (!file.value) return
  loadingShareHistory.value = true
  try {
    const all = await listOutgoingShares()
    shareHistory.value = all.filter((s: any) => s.file_id === file.value!.id)
  } catch {
    shareHistory.value = []
  } finally {
    loadingShareHistory.value = false
  }
}

async function attemptSign() {
  signing.value = true
  try {
    await signPdf(file.value!.id)
    toast.show('Signed successfully')
    await handleVerify()
  } catch (err: any) {
    if (isReauth(err)) {
      const password = await reauthModalRef.value?.open()
      if (password) {
        await authStore.login(authStore.user?.username ?? '', password)
        await signPdf(file.value!.id)
        toast.show('Signed successfully')
        await handleVerify()
      } else {
        throw new Error('Reauth cancelled')
      }
    } else {
      throw err
    }
  } finally {
    signing.value = false
  }
}

async function handleSign() {
  if (!file.value) return
  try {
    await attemptSign()
  } catch (err: any) {
    toast.show(err?.error ?? 'Sign failed')
  }
}

onMounted(async () => {
  await fetchFile()
  if (file.value && isPdf()) {
    await handleVerify()
  }
  if (!isShared) {
    await fetchShareHistory()
  }
})
</script>

<template>
  <div class="file-detail-view">
    <ReauthModal ref="reauthModalRef" />

    <div class="detail-header">
      <button class="btn btn-outline" @click="goBack">← Back</button>
      <h1 v-if="file">{{ file.original_name }}</h1>
    </div>

    <div v-if="error" class="error-banner">{{ error }}</div>

    <div v-if="file && !loading" class="detail-body">
      <div class="detail-meta">
        <div class="meta-item">
          <span class="meta-label">Size</span>
          <span class="meta-value">{{ formatSize(file.plaintext_size) }}</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Type</span>
          <span class="meta-value">{{ file.content_type }}</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Uploaded</span>
          <span class="meta-value">{{ file.created_at }}</span>
        </div>
        <div v-if="isShared" class="meta-item">
          <span class="meta-label">Owner</span>
          <span class="meta-value">{{ ownerUsername }}</span>
        </div>
        <div v-if="isShared" class="shared-badge">
          Shared by {{ ownerUsername }}
        </div>
      </div>

      <div class="detail-actions">
        <button class="btn btn-primary" @click="handleDownload">Download</button>

        <template v-if="isPdf()">
          <button
            class="btn btn-outline"
            @click="handleSign"
            :disabled="signing || isShared"
            :title="isShared ? 'Sign PDF — owner only' : 'Sign PDF'"
          >
            Sign
          </button>
          <button
            class="btn btn-outline"
            @click="handleVerify"
            :disabled="verifying"
            title="Verify PDF"
          >
            Verify
          </button>
        </template>
        <button
          v-if="!isShared"
          class="btn btn-outline"
          @click="router.push('/compose?attach=' + file.id)"
          title="Share"
        >
          Share
        </button>
      </div>

      <div class="detail-section" v-if="isPdf()">
        <h2>Signatures</h2>
        <VerifyPanel
          v-if="verifyResult"
          :result="verifyResult"
          :is-owner="!isShared"
          @sign="handleSign"
        />
      </div>

      <div class="detail-section" v-if="!isShared">
        <h2>Share History</h2>
        <div v-if="loadingShareHistory" class="loading-state"><p>Loading…</p></div>
        <div v-else-if="shareHistory.length === 0" class="empty-state"><p>No shares yet.</p></div>
        <div v-else class="share-list">
          <div v-for="s in shareHistory" :key="s.id" class="share-item">
            <div class="share-info">
              <div class="share-file">{{ s.file_name }}</div>
              <div class="share-meta">
                <span>To: {{ s.recipient?.username || 'Unknown' }}</span>
                <span>·</span>
                <span>{{ s.status }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div v-if="loading" class="loading-state">
      <p>Loading file details...</p>
    </div>
  </div>
</template>

<style scoped>
.file-detail-view {
  max-width: 600px;
  margin: 0 auto;
  padding: 1.5rem;
}

.detail-header {
  display: flex;
  align-items: center;
  gap: 1rem;
  margin-bottom: 1.5rem;
}

.detail-header h1 {
  font-size: 1.5rem;
  color: var(--color-text);
  flex: 1;
}

.detail-body {
  display: flex;
  flex-direction: column;
  gap: 1.5rem;
}

.detail-meta {
  background: var(--color-bg-input);
  border: 1px solid var(--color-border);
  border-radius: 8px;
  padding: 1.5rem;
}

.meta-item {
  display: flex;
  justify-content: space-between;
  padding: 0.5rem 0;
  border-bottom: 1px solid var(--color-border);
}

.meta-item:last-child {
  border-bottom: none;
}

.meta-label {
  color: var(--color-text-muted);
  font-size: 0.875rem;
}

.meta-value {
  font-weight: 500;
  color: var(--color-text);
}

.shared-badge {
  margin-top: 1rem;
  padding: 0.5rem 1rem;
  background: #f0f7ff;
  color: var(--color-primary);
  border-radius: 6px;
  font-size: 0.875rem;
  font-weight: 500;
}

.detail-actions {
  display: flex;
  gap: 0.75rem;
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

.btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--color-primary);
  color: #fff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--color-primary-hover);
}

.btn-outline {
  background: var(--color-bg-input);
  color: var(--color-text);
  border: 1px solid var(--color-border);
}

.detail-section {
  padding: 1.5rem;
  background: var(--color-bg-input);
  border: 1px solid var(--color-border);
  border-radius: 8px;
}

.detail-section h2 {
  font-size: 1rem;
  color: var(--color-text);
  margin-bottom: 0.5rem;
}

.detail-section p {
  color: var(--color-text-muted);
  font-size: 0.875rem;
}

.loading-state {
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
</style>