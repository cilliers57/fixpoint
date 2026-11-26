// Product brand mark — a plain inline SVG, not a raster image, so it never
// needs matching .png/.webp exports and stays crisp at any size. Replaces
// the three places that used to render /logo.png (sidebar header, login,
// setup) with one shared component instead of three copies of an <img>.
//
// Two independently themeable layers: the badge (rect) takes its color from
// `className` via `currentColor`, same as any other icon; the checkmark
// glyph defaults to white (right for a colored badge on a plain background,
// e.g. the sidebar) but can be overridden with the --brand-mark-glyph CSS
// variable via `style` for a badge sitting on an already-colored panel
// (e.g. login/setup, where the badge itself is white and the glyph needs to
// be the panel's own color instead).
export function BrandMark({ className, style }: { className?: string; style?: React.CSSProperties }) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      style={style}
      aria-hidden="true"
    >
      <rect width="40" height="40" rx="10" fill="currentColor" />
      <path
        d="M12 21.5L17 26.5L28 14"
        stroke="var(--brand-mark-glyph, white)"
        strokeWidth="3.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
