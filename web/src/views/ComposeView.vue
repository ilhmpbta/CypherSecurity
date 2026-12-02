<script setup lang="ts">
import { onMounted, ref, computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDriveStore } from '@/stores/drive'
import { useAuthStore } from '@/stores/auth'
import { useToast } from '@/stores/toast'
import { send as sendMessage } from '@/api/messages'
import { isReauth } from '@/api/client'
import ReauthModal from '@/components/ReauthModal.vue'


const route = useRoute()
const router = useRouter()
const driveStore = useDriveStore()
const authStore = useAuthStore()
const toast = useToast()

const to = ref('')
const subject = ref('')
const body = ref('')
const attachedFileIds = ref<string[]>([])
const signing = ref(false)
const sendError = ref<string | null>(null)
const reauthModalRef = ref<InstanceType<typeof ReauthModal> | null>(null)

const ownedFiles = computed(() => driveStore.ownedFiles)

const prefillAttach = computed(() => {
  const v = route.query.attach
  const arr = Array.isArray(v) ? v : (v !== undefined ? [v] : [])
  return arr.filter(Boolean).map((id) => String(id))
})

function isAttached(fileId: string): boolean {
  return attachedFileIds.value.includes(fileId)
}

function toggleAttachment(fileId: string) {
  if (isAttached(fileId)) {
    attachedFileIds.value = attachedFileIds.value.filter((id) => id !== fileId)
  } else {
    attachedFileIds.value = [...attachedFileIds.value, fileId]
  }
}

async function handleSubmit(e: Event) {
  e.preventDefault()
  sendError.value = null
  signing.value = true
  try {
    await sendMessage({
      recipient_username: to.value,
      subject: subject.value,
      body: body.value,
      attach_file_ids: attachedFileIds.value.length > 0 ? attachedFileIds.value : undefined,
    })
    toast.show('Message sent')
    router.push('/sent')
  } catch (err: any) {
    if (isReauth(err)) {
      const password = await reauthModalRef.value?.open()
      if (password) {
        await authStore.login(authStore.user?.username ?? '', password)
        try {
          await sendMessage({
            recipient_username: to.value,
            subject: subject.value,
            body: body.value,
            attach_file_ids: attachedFileIds.value.length > 0 ? attachedFileIds.value : undefined,
          })
          toast.show('Message sent')
          router.push('/sent')
        } catch (err2: any) {
          const msg = err2?.error ?? 'Send failed'
          sendError.value = msg
          toast.show(msg)
        }
      } else {
        toast.show('Send cancelled')
      }
    } else {
      const msg = err?.error ?? 'Send failed'
      sendError.value = msg
      toast.show(msg)
    }
  } finally {
    signing.value = false
  }
}

onMounted(async () => {
  try {
    await driveStore.fetchOwned()
    // Prefill attachment from query param
    for (const id of prefillAttach.value) {
      if (!isAttached(id)) {
        attachedFileIds.value = [...attachedFileIds.value, id]
      }
    }
  } catch {
    // error surfaced via driveStore.error
  }
})
</script>

<template>
  <div class="compose-view">
    <ReauthModal ref="reauthModalRef" />

    <div class="view-header">
      <h1>Compose</h1>
      <button class="btn btn-outline" @click="router.push('/drive')">Cancel</button>
    </div>

    <div v-if="driveStore.error" class="error-banner">{{ driveStore.error }}</div>

    <div v-if="sendError" class="error-banner">{{ sendError }}</div>

    <form @submit="handleSubmit" class="compose-form">
      <div class="form-group">
        <label for="compose-to">To</label>
        <input
          id="compose-to"
          type="text"
          v-model="to"
          placeholder="Recipient username"
          required
        />
      </div>

      <div class="form-group">
        <label for="compose-subject">Subject</label>
        <input
          id="compose-subject"
          type="text"
          v-model="subject"
          placeholder="Subject"
          required
        />
      </div>

      <div class="form-group">
        <label for="compose-body">Body</label>
        <textarea
          id="compose-body"
          v-model="body"
          placeholder="Write your message…"
          rows="6"
        ></textarea>
      </div>

      <div class="form-group">
        <label class="form-label">Attachments</label>
        <div class="attachment-picker">
          <div
            v-for="file in ownedFiles"
            :key="file.id"
            class="attachment-option"
            :class="{ selected: isAttached(file.id) }"
            @click="toggleAttachment(file.id)"
          >
            <input
              type="checkbox"
              :checked="isAttached(file.id)"
              :value="file.id"
              @change="toggleAttachment(file.id)"
              style="display: none"
            />
            <span class="attachment-icon">{{ file.content_type === 'application/pdf' ? '📄' : '📎' }}</span>
            <span class="attachment-name">{{ file.original_name }}</span>
            <span v-if="isAttached(file.id)" class="attachment-selected">✓</span>
          </div>
        </div>
        <div v-if="(ownedFiles ?? []).length === 0" class="attachment-empty">
          <p>No files available to attach. Upload a file first.</p>
        </div>
      </div>

      <div class="form-actions">
        <button class="btn btn-outline" type="button" @click="router.push('/drive')">Cancel</button>
        <button class="btn btn-primary" :disabled="signing || !to || !subject">{{ signing ? 'Sending…' : 'Send' }}</button>
      </div>
    </form>
  </div>
</template>

<style scoped>
.compose-view {
  max-width: 600px;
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

.form-group {
  margin-bottom: 1rem;
}

.form-label {
  display: block;
  font-size: 0.875rem;
  color: var(--color-text-muted);
  margin-bottom: 0.375rem;
  font-weight: 500;
}

.form-group input,
.form-group textarea {
  width: 100%;
  padding: 0.5rem;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background: var(--color-bg-input);
  color: var(--color-text);
  font-size: 0.9375rem;
  box-sizing: border-box;
}

.form-group textarea {
  resize: vertical;
}

.attachment-picker {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  padding: 0.75rem;
  background: var(--color-bg-input);
}

.attachment-option {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem;
  border-radius: 4px;
  cursor: pointer;
  transition: background 0.15s;
}

.attachment-option:hover {
  background: var(--color-bg-hover);
}

.attachment-option.selected {
  background: #e3f2fd;
  border: 1px solid var(--color-primary);
}

.attachment-icon {
  font-size: 1.25rem;
  flex-shrink: 0;
}

.attachment-name {
  flex: 1;
  font-size: 0.9375rem;
  color: var(--color-text);
}

.attachment-selected {
  color: var(--color-primary);
  font-weight: 600;
  flex-shrink: 0;
}

.attachment-empty {
  padding: 1rem;
  color: var(--color-text-muted);
  text-align: center;
}

.form-actions {
  display: flex;
  gap: 0.75rem;
  justify-content: flex-end;
  margin-top: 1rem;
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

.error-banner {
  background: var(--color-danger-light);
  color: var(--color-danger);
  padding: 0.75rem 1rem;
  border-radius: 6px;
  margin-bottom: 1rem;
  font-size: 0.875rem;
}
</style>
