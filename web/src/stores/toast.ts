import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface Toast {
  id: number
  message: string
}

export const useToastStore = defineStore('toast', () => {
  const toasts = ref<Toast[]>([])
  let nextId = 0

  function show(message: string) {
    const id = nextId++
    toasts.value.push({ id, message })
    setTimeout(() => {
      dismiss(id)
    }, 4000)
  }

  function dismiss(id: number) {
    toasts.value = toasts.value.filter(t => t.id !== id)
  }

  return {
    toasts,
    show,
    dismiss,
  }
})

export const useToast = () => {
  const store = useToastStore()
  return {
    show: store.show,
    dismiss: store.dismiss,
    toasts: store.toasts,
  }
}
