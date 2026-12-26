export interface Toast {
  id: number;
  kind: "success" | "info" | "error";
  text: string;
  /** Technical text for bug reports. */
  detail?: string;
  action?: { label: string; run: () => void };
}

const SHOWN = 4;
const DURATION = 5000;

class Toasts {
  list = $state.raw<Toast[]>([]);
  private next = 0;

  /** Problems stay until they are closed, everything else leaves by itself. */
  show(toast: Omit<Toast, "id">) {
    const id = this.next++;
    // The same message again replaces the old one instead of piling up.
    const others = this.list.filter((t) => t.text !== toast.text || t.detail !== toast.detail);
    this.list = [...others, { ...toast, id }].slice(-SHOWN);
    if (toast.kind !== "error") setTimeout(() => this.close(id), DURATION);
  }

  close(id: number) {
    this.list = this.list.filter((toast) => toast.id !== id);
  }
}

export const toasts = new Toasts();
