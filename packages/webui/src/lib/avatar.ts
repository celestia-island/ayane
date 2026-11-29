import { ref } from "vue";

const STORAGE_KEY = "ayane.avatar";

/** The avatar's data URL, shared by the header trigger and the account
 *  page: ONE ref, so an upload on the account page repaints the header
 *  trigger without a storage event (same-tab writes fire none). The
 *  bytes live in localStorage only — the server holds no avatar, and
 *  the note on the account page says so. */
const avatar = ref(localStorage.getItem(STORAGE_KEY) || "");

/** Store a fresh upload (a data URL the caller compressed). */
function setAvatar(dataUrl: string): void {
  avatar.value = dataUrl;
  localStorage.setItem(STORAGE_KEY, dataUrl);
}

/** Remove the avatar: the letter fallback takes over everywhere. */
function removeAvatar(): void {
  avatar.value = "";
  localStorage.removeItem(STORAGE_KEY);
}

/** Compress an image file into the stored avatar: a 128px cover crop as
 *  JPEG — small enough for localStorage, big enough for the trigger. */
function compressToAvatar(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("read failed"));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error("decode failed"));
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = 128;
        canvas.height = 128;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          reject(new Error("canvas unavailable"));
          return;
        }
        const scale = Math.max(128 / img.width, 128 / img.height);
        const w = img.width * scale;
        const h = img.height * scale;
        ctx.drawImage(img, (128 - w) / 2, (128 - h) / 2, w, h);
        resolve(canvas.toDataURL("image/jpeg", 0.85));
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  });
}

export const avatarUrl = avatar;
export { setAvatar, removeAvatar, compressToAvatar };
