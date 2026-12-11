import { defineConfig } from "tsdown";

const common = {
  entry: { index: "src/index.ts" },
  minify: true,
  dts: true,
  platform: "neutral" as const,
  sourcemap: true,
  exports: true,
  deps: { onlyBundle: [] as string[] },
};

export default defineConfig([
  { ...common, format: "esm" },
  { ...common, format: "cjs", outDir: "dist.commonjs" },
]);
