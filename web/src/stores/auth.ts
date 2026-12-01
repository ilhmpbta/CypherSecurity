import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { login, register, logout, me } from '@/api/auth'
import { useDriveStore } from './drive'
import type { User } from '@/api/auth'

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)

  const isAuthenticated = computed(() => !!user.value)

  async function loginUser(username: string, password: string): Promise<void> {
    loading.value = true
    error.value = null
    try {
      const res = await login(username, password)
      if (res.user) {
        user.value = res.user
      } else {
        await refresh()
      }
    } catch (err: any) {
      error.value = err?.error ?? 'Login failed'
      throw err
    } finally {
      loading.value = false
    }
  }

  async function registerUser(
    username: string,
    password: string
  ): Promise<void> {
    loading.value = true
    error.value = null
    try {
      await register(username, password)
      await loginUser(username, password)
    } catch (err: any) {
      error.value = err?.error ?? 'Registration failed'
      throw err
    } finally {
      loading.value = false
    }
  }

  async function logoutUser(): Promise<void> {
    loading.value = true
    error.value = null
    try {
      await logout()
    } finally {
      user.value = null
      useDriveStore().clear()
      loading.value = false
    }
  }

  async function refresh(): Promise<void> {
    try {
      user.value = await me()
    } catch {
      user.value = null
    }
  }

  return {
    user,
    loading,
    error,
    isAuthenticated,
    login: loginUser,
    register: registerUser,
    logout: logoutUser,
    refresh,
  }
})
