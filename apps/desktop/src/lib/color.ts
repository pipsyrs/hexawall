type Rgb = [number, number, number];

export const ACCENTS = {
  blue: "#228cfa",
  teal: "#0f9d94",
  green: "#3f9142",
  amber: "#d98a00",
  red: "#e0524d",
  violet: "#8560e8",
  slate: "#6b7c90",
} as const;

export const BACKGROUNDS = { light: "#ffffff", dark: "#1a2430" } as const;

export const isHex = (value: string) => /^#[0-9a-f]{6}$/i.test(value);

function parse(hex: string): Rgb {
  const value = Number.parseInt(hex.slice(1), 16);
  return [(value >> 16) & 255, (value >> 8) & 255, value & 255];
}

const format = (rgb: Rgb) =>
  `#${rgb.map((c) => Math.round(c).toString(16).padStart(2, "0")).join("")}`;

function luminance(hex: string): number {
  const [r, g, b] = parse(hex).map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  }) as Rgb;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrast(a: string, b: string): number {
  const [x, y] = [luminance(a), luminance(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

/** Moves a color toward black or white until it is readable against `background`. */
export function readable(color: string, background: string, minimum: number): string {
  const target = luminance(background) > 0.18 ? 0 : 255;
  const rgb = parse(color);
  for (let step = 0; step <= 50; step++) {
    const mixed = format(rgb.map((c) => c + (target - c) * (step / 50)) as Rgb);
    if (contrast(mixed, background) >= minimum) return mixed;
  }
  return target === 0 ? "#000000" : "#ffffff";
}

/** Every use of the accent color, safe for any color the user picks. */
export function accentTokens(accent: string, theme: "light" | "dark") {
  const base = isHex(accent) ? accent : ACCENTS.blue;
  const background = BACKGROUNDS[theme];
  return {
    "--accent": readable(base, background, 3),
    "--accent-text": readable(base, background, 5.8),
    "--accent-fill": readable(base, "#ffffff", 4.6),
  };
}
