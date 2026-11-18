export default {
  preset: "ts-jest",
  testEnvironment: "node",
  moduleNameMapper: {
    "^src/(.*)$": "<rootDir>/src/$1",
  },
  setupFilesAfterEnv: ["<rootDir>/src/tests/setupTests.ts"],
  modulePathIgnorePatterns: ["./dist/"],
  coveragePathIgnorePatterns: [],
  collectCoverageFrom: [
    "./src/**/*.ts",
    "!./src/**/*.test.ts",
    "!./src/tests/**",
    "!./src/typescript-client/**", // generated/hand-patched client
    "!./src/**/*.d.ts",
  ],
  coverageThreshold: {
    global: {
      branches: 55,
      functions: 75,
      lines: 70,
      statements: 70,
    },
  },
};
