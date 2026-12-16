import { cn } from "../lib/cn";
import { CopyButton } from "./CopyButton";

/** Preformatted text (nginx output, config, PEM), always rendered as text. <CodeBlock text={detail} copy /> */
export function CodeBlock({ text, copy, className }: { text: string; copy?: boolean; className?: string }) {
  return (
    <div className={cn("relative rounded-lg border border-line bg-canvas", className)}>
      <pre className="max-h-96 overflow-auto p-3 pr-10 font-mono text-[12.5px] leading-5 whitespace-pre">{text}</pre>
      {copy && <CopyButton value={text} className="absolute top-1.5 right-1.5" />}
    </div>
  );
}
