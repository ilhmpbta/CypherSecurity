<script setup lang="ts">
import { ref, nextTick } from "vue";

const visible = ref(false);
const password = ref<string>("");
const submitting = ref(false);
let resolvePromise: ((value: string | null) => void) | null = null;

const inputRef = ref<HTMLInputElement | null>(null);

function open(): Promise<string | null> {
  return new Promise((resolve) => {
    resolvePromise = resolve;
    password.value = "";
    submitting.value = false;
    visible.value = true;
    nextTick(() => {
      inputRef.value?.focus();
    });
  });
}

function close(value: string | null) {
  visible.value = false;
  password.value = "";
  submitting.value = false;
  if (resolvePromise) {
    resolvePromise(value);
    resolvePromise = null;
  }
}

function handleSubmit(e: Event) {
  e.preventDefault();
  if (!password.value || submitting.value) return;
  submitting.value = true;
  setTimeout(() => {
    submitting.value = false;
    if (resolvePromise) {
      const p = password.value;
      const resolve = resolvePromise;
      close(p);
      resolve(p);
    }
  }, 100);
}

function handleCancel() {
  close(null);
  if (resolvePromise) {
    resolvePromise(null);
  }
}

function handleKeydown(e: KeyboardEvent) {
  if (e.key === "Escape") {
    handleCancel();
  } else if (e.key === "Enter") {
    handleSubmit(e);
  }
}

defineExpose({
  open,
});
</script>

<template>
  <div
    v-if="visible"
    class="reauth-modal-overlay"
    @keydown="handleKeydown"
  >
    <div class="reauth-modal">
      <h2>Re-authentication Required</h2>
      <p>Enter your password to unlock your session key.</p>

      <div class="form-group">
        <label for="reauth-password">Password</label>
        <input
          ref="inputRef"
          id="reauth-password"
          type="password"
          v-model="password"
          placeholder="Enter password"
        />
      </div>

      <div v-if="submitting" class="spinner">
        <div class="spinner-dot"></div>
        <div class="spinner-dot"></div>
        <div class="spinner-dot"></div>
      </div>

      <div class="modal-actions">
        <button class="btn btn-outline" @click="handleCancel">Cancel</button>
        <button
          class="btn btn-primary"
          @click="handleSubmit"
          :disabled="!password || submitting"
        >
          Unlock
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.reauth-modal-overlay {
  position: fixed;
  top: 0;
  left: 0;
  width: 100%;
  height: 100%;
  background: rgba(0, 0, 0, 0.5);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}

.reauth-modal {
  background: var(--color-bg-input);
  border: 1px solid var(--color-border);
  border-radius: 8px;
  padding: 1.5rem;
  width: 320px;
  box-shadow: 0 4px 20px rgba(0, 0, 0, 0.2);
}

.reauth-modal h2 {
  font-size: 1.25rem;
  color: var(--color-text);
  margin: 0 0 0.5rem 0;
}

.reauth-modal p {
  font-size: 0.875rem;
  color: var(--color-text-muted);
  margin: 0 0 1.25rem 0;
}

.form-group {
  margin-bottom: 1rem;
}

.form-group label {
  display: block;
  font-size: 0.875rem;
  color: var(--color-text);
  margin-bottom: 0.25rem;
}

.form-group input {
  width: 100%;
  padding: 0.5rem;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background: var(--color-bg-input);
  color: var(--color-text);
  font-size: 0.9375rem;
  box-sizing: border-box;
}

.modal-actions {
  display: flex;
  gap: 0.5rem;
  margin-top: 1rem;
}

.spinner {
  display: flex;
  gap: 4px;
  justify-content: center;
  margin: 1rem 0;
}

.spinner-dot {
  width: 8px;
  height: 8px;
  background: var(--color-primary);
  border-radius: 50%;
  animation: bounce 1.4s infinite ease-in-out both;
}

.spinner-dot:nth-child(1) {
  animation-delay: -0.32s;
}
.spinner-dot:nth-child(2) {
  animation-delay: -0.16s;
}

@keyframes bounce {
  0%,
  100%,
  80% {
    transform: scale(0);
  }
  40% {
    transform: scale(1);
  }
}

.btn {
  padding: 0.625rem 1rem;
  border-radius: 6px;
  font-size: 0.9375rem;
  font-weight: 500;
  cursor: pointer;
  border: none;
  transition: opacity 0.2s;
  flex: 1;
}

.btn-outline {
  background: var(--color-bg-input);
  color: var(--color-text);
  border: 1px solid var(--color-border);
}

.btn-primary {
  background: var(--color-primary);
  color: #fff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--color-primary-hover);
}

.btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>