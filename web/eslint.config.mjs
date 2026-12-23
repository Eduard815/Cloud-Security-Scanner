import next from "eslint-config-next";

const config = [
  ...next,
  { ignores: ["src/lib/api-types.ts", ".next/**", "node_modules/**"] },
];

export default config;
