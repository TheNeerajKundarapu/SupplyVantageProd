import { th } from "./theme.js";

export function printBanner(): void {
  const { cyan, boldCyan, dim, reset } = th;
  const W = 46;
  const hr = "─".repeat(W);
  const row = (content: string, visLen: number) => {
    const pad = " ".repeat(Math.max(0, W - visLen));
    return `${cyan}│${reset}${content}${pad}${cyan}│${reset}`;
  };
  process.stderr.write(
    [
      "",
      `${cyan}╭${hr}╮${reset}`,
      row("", 0),
      row(`   ${boldCyan}◆  S E C U R E D E P${reset}`, 23),
      row(`      ${dim}Supply Chain Risk Triage${reset}`, 30),
      row("", 0),
      `${cyan}╰${hr}╯${reset}`,
      "",
      "",
    ].join("\n"),
  );
}

export function sectionHeader(title: string): string {
  const bar = "─".repeat(Math.max(0, 44 - title.length));
  return `\n${th.cyan}  ◆ ${th.boldCyan}${title} ${th.cyan}${bar}${th.reset}\n\n`;
}

export function status(icon: string, msg: string): void {
  process.stderr.write(`${th.cyan}  ${icon} ${th.reset}${msg}\n`);
}

export function done(msg: string): void {
  process.stderr.write(`\n${th.boldGreen}  ✓ ${th.reset}${msg}\n\n`);
}
