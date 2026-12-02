import { defineStore } from 'pinia'
import { ref } from 'vue'
import { listOutgoing as listSharesOutgoing, generate as generateKey, revoke as revokeShare } from '@/api/shares'
import { listSent as listMessagesSent, del as deleteMsg } from '@/api/messages'
import type { Message } from '@/types/api'
import type { ShareInvitation } from '@/types/api'

export const useSentStore = defineStore('sent', () => {
  const messages = ref<Message[]>([])
  const invitations = ref<ShareInvitation[]>([])
  const loading = ref(false)
  const error = ref<string | null>(null)

  async function fetchAll() {
    loading.value = true
    error.value = null
    try {
      const [msgList, shareList] = await Promise.all([
        listMessagesSent(),
        listSharesOutgoing(),
      ])
      messages.value = msgList ?? []
      invitations.value = shareList ?? []
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to load sent items'
      throw e
    } finally {
      loading.value = false
    }
  }

  async function exportKey(id: string): Promise<{ blob: Blob; filename: string }> {
    try {
      return await generateKey(id)
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to export key'
      throw e
    }
  }

  async function revoke(id: string) {
    try {
      const updated = await revokeShare(id)
      const idx = invitations.value.findIndex((i) => i.id === id)
      if (idx !== -1) {
        invitations.value[idx] = updated
      }
      return updated
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to revoke invitation'
      throw e
    }
  }

  async function del(id: string) {
    try {
      await deleteMsg(id)
      messages.value = messages.value.filter((m) => m.id !== id)
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to delete message'
      throw e
    }
  }

  return {
    messages,
    invitations,
    loading,
    error,
    fetchAll,
    exportKey,
    revoke,
    del,
  }
})
