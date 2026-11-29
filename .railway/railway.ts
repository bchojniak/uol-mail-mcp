import { defineRailway, github, project, service, volume } from "railway/iac";

export const partial = "uol-mail-mcp";

export default defineRailway(() => {
  const dataVolume = volume("uol-mail-mcp-volume", {
    region: "us-west2",
    sizeMB: 5000,
  });
  const uolMailMcp = service("uol-mail-mcp", {
    source: github("bchojniak/uol-mail-mcp", { branch: "main", checkSuites: false }),
    build: { buildEnvironment: "V3", builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    replicas: { "us-west2": 1 },
    deploy: {
      overlapSeconds: 0,
      restartPolicyType: "ON_FAILURE",
      restartPolicyMaxRetries: 10,
    },
    volumeMounts: { "/data": dataVolume },
  });

  return project("uol-mail-mcp", {
    variables: { managed: false },
    resources: [dataVolume, uolMailMcp],
  });
});
