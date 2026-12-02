import { defineStore } from "pinia";
import { ref } from "vue";
import {
  list,
  listSharedWithMe,
  uploadFile as uploadFileApi,
  deleteFile as deleteFileApi,
} from "@/api/files";
import type { ListedFile, SharedFile } from "@/types/api";

export const useDriveStore = defineStore("drive", () => {
  const ownedFiles = ref<ListedFile[]>([]);
  const sharedFiles = ref<SharedFile[]>([]);
  const loadingOwned = ref(false);
  const loadingShared = ref(false);
  const error = ref<string | null>(null);

  async function fetchOwned() {
    loadingOwned.value = true;
    error.value = null;
    try {
      ownedFiles.value = await list();
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? "Failed to load files";
      throw e;
    } finally {
      loadingOwned.value = false;
    }
  }

  async function fetchShared() {
    loadingShared.value = true;
    error.value = null;
    try {
      sharedFiles.value = await listSharedWithMe();
    } catch (e: any) {
      error.value = e?.error ?? e?.message ?? "Failed to load shared files";
      throw e;
    } finally {
      loadingShared.value = false;
    }
  }

  async function upload(file: File) {
    await uploadFileApi(file);
    await fetchOwned();
  }

  async function remove(id: string) {
    await deleteFileApi(id);
    ownedFiles.value = ownedFiles.value.filter((f) => f.id !== id);
  }

  function clear() {
    ownedFiles.value = [];
    sharedFiles.value = [];
    error.value = null;
  }

  return {
    ownedFiles,
    sharedFiles,
    loadingOwned,
    loadingShared,
    error,
    fetchOwned,
    fetchShared,
    upload,
    remove,
    clear,
  };
});
