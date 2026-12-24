import { expect, test } from "bun:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));

for (const [fixture, expectedExit] of [["clean", 0], ["malicious", 1]] as const) {
  test(`classifies the ${fixture} skill fixture`, async () => {
    const file = fileURLToPath(new URL(`fixtures/${fixture}.skill.md`, import.meta.url));
    const process = Bun.spawn([Bun.which("bun")!, cli, file, "--format", "sarif"], {
      stdout: "pipe",
    });
    const { runs } = await new Response(process.stdout).json() as {
      runs: Array<{ results: unknown[] }>;
    };
    expect(await process.exited).toBe(expectedExit);
    expect(runs).toHaveLength(1);
    expect(runs[0]!.results.length > 0).toBe(expectedExit === 1);
  });
}

test("rejects --rules without a directory", async () => {
  const file = fileURLToPath(new URL("fixtures/clean.skill.md", import.meta.url));
  const process = Bun.spawn([Bun.which("bun")!, cli, file, "--rules"], {
    stdout: "ignore",
    stderr: "pipe",
  });
  expect(await new Response(process.stderr).text()).toBe("Error: --rules requires a directory\n");
  expect(await process.exited).toBe(1);
});
