import { en } from "./en.ts";
import { id } from "./id.ts";

/** The compiler rejects a translation with missing or extra entries. */
export type Dictionary = typeof en;
export type Language = "en" | "id";

export const dictionaries: Record<Language, Dictionary> = { en, id };
