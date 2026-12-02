import { defineStore } from 'pinia'
import { ref } from 'vue'
import { listInbox as listSharesInbox, accept as acceptShare, decline as declineShare, importBlob as importBlobApi } from '@/api/shares'
import { listInbox as listMessagesInbox, markRead as markReadMsg } from '@/api/messages'
import type { Message } from '@/types/api'
import type { ShareInvitation } from '@/types/api'

export const useInboxStore = defineStore('inbox', () => {
  const messages = ref<Message[]>([])
  const invitations = ref<ShareInvitation[]>([])
  const loading = ref(false)
  const error = ref<string | null>(null)

  async function fetchAll() {
    loading.value = true
    error.value = null
    try {
      const [msgList, shareList] = await Promise.all([
        listMessagesInbox(),
        listSharesInbox(),
      ])
      messages.value = msgList ?? []
      invitations.value = shareList ?? []
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to load inbox'
      throw e
    } finally {
      loading.value = false
    }
  }

  async function accept(id: string) {
    try {
      const updated = await acceptShare(id)
      const idx = invitations.value.findIndex((i) => i.id === id)
      if (idx !== -1) {
        invitations.value[idx] = updated
      }
      return updated
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to accept invitation'
      throw e
    }
  }

  async function decline(id: string) {
    try {
      const updated = await declineShare(id)
      const idx = invitations.value.findIndex((i) => i.id === id)
      if (idx !== -1) {
        invitations.value[idx] = updated
      }
      return updated
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to decline invitation'
      throw e
    }
  }

  async function unlock(id: string, file: File) {
    try {
      const updated = await importBlobApi(file)
      const idx = invitations.value.findIndex((i) => i.id === id)
      if (idx !== -1) {
        invitations.value[idx] = updated
      }
      return updated
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? 'Failed to unlock file'
      throw e
    }
  }

  async function markRead(id: string) {
    try {
      await markReadMsg(id)
      const idx = messages.value.findIndex((m) => m.id === id)
      if (idx !== -1) {
        messages.value[idx] = { ...messages.value[idx], read_at: new Date().toISOString() }
      }
    } catch {
      // mark-read failures are non-fatal
    }
  }

  return {
    messages,
    invitations,
    loading,
    error,
    fetchAll,
    accept,
    decline,
    unlock,
    markRead,
  }
})
