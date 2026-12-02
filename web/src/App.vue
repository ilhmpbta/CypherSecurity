<script setup lang="ts">
import { RouterView, useRoute } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { computed } from 'vue'
import AppHeader from '@/components/AppHeader.vue'

const authStore = useAuthStore()
const route = useRoute()

const AUTH_ROUTES = ['/login', '/register']

const showHeader = computed(() => {
  if (!authStore.isAuthenticated) return false
  return !AUTH_ROUTES.includes(route.path)
})
</script>

<template>
  <div>
    <AppHeader v-if="showHeader" />
    <RouterView />
  </div>
</template>

<style scoped>
/* App-level styles if needed */
</style>