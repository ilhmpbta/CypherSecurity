<script setup lang="ts">
import { onMounted } from 'vue'
import { useDriveStore } from '@/stores/drive'
import { useRouter } from 'vue-router'
import FileRow from '@/components/FileRow.vue'

const driveStore = useDriveStore()
const router = useRouter()

onMounted(async () => {
  try {
    await driveStore.fetchShared();
  } catch {
    // error is surfaced via driveStore.error
  }
});

function goToMyFiles() {
  router.push('/drive');
}
</script>

<template>
  <div class="shared-view">
    <div class="drive-header">
      <h1>Shared with me</h1>

      <div class="tabs">
        <button class="tab" @click="goToMyFiles">My Files</button>
        <button class="tab active">Shared with me</button>
      </div>
    </div>

    <div v-if="driveStore.loadingShared" class="loading">Loading…</div>

    <div v-if="driveStore.error" class="error-banner">{{ driveStore.error }}</div>

    <div class="file-list">
      <div
        v-if="
          !driveStore.loadingShared &&
          !driveStore.error &&
          driveStore.sharedFiles.length === 0
        "
        class="empty-state"
      >
        <p>
          No shared files yet. When someone sends you a <code>.cskey</code>,
          unlock it in your inbox.
        </p>
      </div>
      <FileRow
        v-else-if="!driveStore.loadingShared && !driveStore.error"
        v-for="file in driveStore.sharedFiles"
        :key="file.id"
        :file="file"
        mode="shared"
      />
    </div>
  </div>
</template>

<style scoped>
.shared-view {
  max-width: 800px;
  margin: 0 auto;
  padding: 1.5rem;
}

.drive-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 1.5rem;
}

.drive-header h1 {
  font-size: 1.5rem;
  color: var(--color-text);
}

.tabs {
  display: flex;
  gap: 0.5rem;
  border-bottom: 2px solid var(--color-border);
  margin-bottom: 1rem;
}

.tab {
  padding: 0.5rem 1rem;
  border: none;
  background: transparent;
  color: var(--color-text-muted);
  cursor: pointer;
  font-size: 0.9375rem;
  border-bottom: 2px solid transparent;
}

.tab.active {
  color: var(--color-primary);
  border-bottom-color: var(--color-primary);
}

.tab:hover {
  color: var(--color-text);
}

.file-list {
  display: flex;
  flex-direction: column;
}

.empty-state {
  padding: 3rem;
  text-align: center;
  color: var(--color-text-muted);
}

.empty-state code {
  color: var(--color-primary);
}
</style>