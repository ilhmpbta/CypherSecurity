<script setup lang="ts">
import { useAuthStore } from '@/stores/auth'
import { useRouter } from 'vue-router'
import { computed } from 'vue'

const authStore = useAuthStore()
const router = useRouter()

const user = computed(() => authStore.user)

const navRoutes = [
  { path: '/inbox', label: 'Inbox' },
  { path: '/sent', label: 'Sent' },
  { path: '/compose', label: 'Compose' },
  { path: '/drive', label: 'Drive' },
  { path: '/drive/shared', label: 'Shared' },
  { path: '/audit', label: 'Audit' },
]

async function handleLogout() {
  await authStore.logout()
  router.push('/login')
}
</script>

<template>
  <header class="app-header">
    <div class="header-brand">
      <router-link to="/drive">CypherMail</router-link>
    </div>

    <nav class="header-nav">
      <router-link
        v-for="(route, key) in navRoutes"
        :key="key"
        :to="route.path"
        class="header-link"
        :class="{ active: $route.path === route.path }"
      >{{ route.label }}</router-link
      >
    </nav>

    <div class="header-actions" v-if="user">
      <span class="header-user">{{ user.username }}</span>
      <button class="btn btn-outline" @click="handleLogout">Logout</button>
    </div>
  </header>
</template>

<style scoped>
.app-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1.5rem;
  background: var(--color-header-bg);
  border-bottom: 1px solid var(--color-border);
}

.header-brand router-link {
  font-size: 1.25rem;
  font-weight: 600;
  color: var(--color-text);
  text-decoration: none;
}

.header-brand router-link:hover {
  opacity: 0.9;
}

.header-nav {
  display: flex;
  gap: 1.5rem;
  align-items: center;
}

.header-link {
  font-size: 0.9375rem;
  color: var(--color-text-muted);
  text-decoration: none;
}

.header-link:hover {
  color: var(--color-text);
}

.header-link.active {
  color: var(--color-primary);
  font-weight: 500;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.header-user {
  font-size: 0.875rem;
  color: var(--color-text);
}

.btn-outline {
  padding: 0.5rem 0.875rem;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background: var(--color-bg-input);
  color: var(--color-text);
  font-size: 0.875rem;
  cursor: pointer;
}

.btn-outline:hover {
  border-color: var(--color-primary);
}
</style>