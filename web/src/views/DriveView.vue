<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useDriveStore } from '@/stores/drive'
import { useRouter } from 'vue-router'
import UploadDropzone from '@/components/UploadDropzone.vue'
import FileRow from '@/components/FileRow.vue'

const driveStore = useDriveStore()
const router = useRouter()

const showUpload = ref(false);

onMounted(async () => {
  try {
    await driveStore.fetchOwned();
  } catch {
    // error is surfaced via driveStore.error in the template
  }
});

function toggleUpload() {
  showUpload.value = !showUpload.value;
}

function goToShared() {
  router.push('/drive/shared');
}
</script>

<template>
  <div class="drive-view">
    <div class="drive-header">
      <h1>Drive</h1>

      <div class="tabs">
        <button class="tab active">My Files</button>
        <button class="tab" @click="goToShared">Shared with me</button>
      </div>

      <div class="header-actions">
        <button class="btn btn-outline" @click="toggleUpload">
          {{ showUpload ? 'Hide' : 'Upload' }}
        </button>
      </div>
    </div>

    <UploadDropzone v-if="showUpload" />

    <div v-if="driveStore.loadingOwned" class="loading">Loading…</div>

    <div v-if="driveStore.error" class="error-banner">{{ driveStore.error }}</div>

    <div class="file-list">
      <div
        v-if="!driveStore.loadingOwned && !driveStore.error && driveStore.ownedFiles.length === 0"
        class="empty-state"
      >
        <p>No files yet. Upload your first document.</p>
      </div>
      <FileRow
        v-else-if="!driveStore.loadingOwned && !driveStore.error"
        v-for="file in driveStore.ownedFiles"
        :key="file.id"
        :file="file"
        mode="owned"
      />
    </div>
  </div>
</template>

<style scoped>
.drive-view {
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

.header-actions {
  display: flex;
  gap: 0.5rem;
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
</style>