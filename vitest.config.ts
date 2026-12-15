import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
	plugins: [react()],
	// Tests run on Node, so `#scrypt` is the native implementation. Point it at
	// the source, not the built lib/ the package.json `imports` map names.
	resolve: {
		alias: {
			"#scrypt": fileURLToPath(
				new URL("./src/scrypt.node.ts", import.meta.url),
			),
		},
	},
	test: {
		environment: "node",
		include: ["src/__tests__/**/*.test.ts"],
		coverage: {
			provider: "v8",
		},
	},
});
