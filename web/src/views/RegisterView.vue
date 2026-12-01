<script setup lang="ts">
import { useAuthStore } from '@/stores/auth'
import { useRouter } from 'vue-router'

const authStore = useAuthStore()
const router = useRouter()

async function handleRegister(e: Event) {
  e.preventDefault()
  const form = e.target as HTMLFormElement
  const fd = new FormData(form)
  const password = fd.get('password') as string
  const confirmPassword = fd.get('confirm_password') as string

  if (password !== confirmPassword) {
    authStore.error = 'Passwords do not match'
    return
  }

  await authStore.register(fd.get('username') as string, password)
  router.push('/drive')
}
</script>

<template>
  <div class="auth-page">
    <div class="auth-card">
      <h1>CypherMail</h1>
      <p class="subtitle">Create your account</p>

      <form @submit="handleRegister" class="auth-form">
        <div v-if="authStore.error" class="error-banner">{{ authStore.error }}</div>

        <div class="field">
          <label for="username">Username</label>
          <input id="username" name="username" type="text" required autofocus />
        </div>

        <div class="field">
          <label for="password">Password</label>
          <input id="password" name="password" type="password" required />
        </div>

        <div class="field">
          <label for="confirm_password">Confirm Password</label>
          <input id="confirm_password" name="confirm_password" type="password" required />
        </div>

        <button type="submit" class="btn btn-primary" :disabled="authStore.loading">
          Create account
        </button>
      </form>

      <p class="auth-footer">
        Already have an account? <router-link to="/login">Sign in</router-link>
      </p>
    </div>
  </div>
</template>

<style scoped>
.auth-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--color-bg);
}

.auth-card {
  width: 100%;
  max-width: 400px;
  padding: 2rem;
}

.auth-card h1 {
  font-size: 1.75rem;
  margin-bottom: 0.25rem;
  color: var(--color-text);
}

.subtitle {
  color: var(--color-text-muted);
  margin-bottom: 1.5rem;
}

.auth-form {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}

.error-banner {
  background: var(--color-danger-light);
  color: var(--color-danger);
  padding: 0.75rem 1rem;
  border-radius: 6px;
  font-size: 0.875rem;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 0.375rem;
}

.field label {
  font-size: 0.875rem;
  font-weight: 500;
  color: var(--color-text);
}

.field input {
  padding: 0.625rem 0.875rem;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background: var(--color-bg-input);
  color: var(--color-text);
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
  opacity: 0.6;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--color-primary);
  color: #fff;
}

.auth-footer {
  margin-top: 1.25rem;
  font-size: 0.875rem;
  text-align: center;
  color: var(--color-text-muted);
}

.auth-footer a {
  color: var(--color-primary);
  text-decoration: none;
}

.auth-footer a:hover {
  text-decoration: underline;
}
</style>