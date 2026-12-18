import Image from "next/image";

import type { ConnectorDisplayMetadata } from "@/lib/connectors";

const sizes = {
  md: { box: "h-11 w-11 rounded-xl", text: "text-[12px]", pixels: 44 },
  lg: { box: "h-12 w-12 rounded-lg", text: "text-[13px]", pixels: 48 },
} as const;

export default function ProviderMark({
  meta,
  size = "md",
}: {
  meta: Pick<ConnectorDisplayMetadata, "logoText" | "logoSrc" | "accentClass" | "provider">;
  size?: keyof typeof sizes;
}) {
  const dimensions = sizes[size];
  if (meta.logoSrc) {
    return (
      <Image
        src={meta.logoSrc}
        alt={`${meta.provider} logo`}
        width={dimensions.pixels}
        height={dimensions.pixels}
        unoptimized
        className={`shrink-0 object-cover ring-1 ring-[color:var(--border)] ${dimensions.box}`}
      />
    );
  }
  return (
    <div className={`flex shrink-0 items-center justify-center ring-1 ${dimensions.box} ${meta.accentClass}`}>
      <span className={`${dimensions.text} font-bold tracking-tight`}>{meta.logoText}</span>
    </div>
  );
}
