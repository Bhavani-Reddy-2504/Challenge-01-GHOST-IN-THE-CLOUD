import type {
  AuditEvent,
  CloudResource,
  ConfigSnapshot,
  EvidenceSummary,
  ForensicArtifact,
  IAMIdentity,
  IAMPolicy,
  InvestigationStatus,
  SimulationResult,
  StorageLog,
  TopologyData,
  VerifyResponse,
} from "../types/forensics";

let activeWorkbenchToken = "";

// Compact pure-JS SHA-256 so client proof works on both HTTPS/localhost and plain HTTP LAN hosts
function sha256Hex(ascii: string): string {
  const rightRotate = (value: number, amount: number) => (value >>> amount) | (value << (32 - amount));
  const maxWord = 0x100000000;
  const words: number[] = [];
  const utf8 = new TextEncoder().encode(ascii);
  const asciiBitLength = utf8.length * 8;

  for (let i = 0; i < utf8.length; i++) {
    words[i >> 2] |= utf8[i] << ((3 - (i % 4)) * 8);
  }
  words[asciiBitLength >> 5] |= 0x80 << (24 - (asciiBitLength % 32));
  words[(((asciiBitLength + 64) >> 9) << 4) + 15] = asciiBitLength;

  const hash = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];
  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  const w = new Array<number>(64);
  for (let j = 0; j < words.length; j += 16) {
    const oldHash = hash.slice(0);
    for (let i = 0; i < 64; i++) {
      if (i < 16) {
        w[i] = words[j + i] | 0;
      } else {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
        const s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      const ch = (hash[4] & hash[5]) ^ (~hash[4] & hash[6]);
      const maj = (hash[0] & hash[1]) ^ (hash[0] & hash[2]) ^ (hash[1] & hash[2]);
      const S0 = rightRotate(hash[0], 2) ^ rightRotate(hash[0], 13) ^ rightRotate(hash[0], 22);
      const S1 = rightRotate(hash[4], 6) ^ rightRotate(hash[4], 11) ^ rightRotate(hash[4], 25);
      const t1 = (hash[7] + S1 + ch + k[i] + w[i]) | 0;
      const t2 = (S0 + maj) | 0;
      hash[7] = hash[6];
      hash[6] = hash[5];
      hash[5] = hash[4];
      hash[4] = (hash[3] + t1) | 0;
      hash[3] = hash[2];
      hash[2] = hash[1];
      hash[1] = hash[0];
      hash[0] = (t1 + t2) | 0;
    }
    for (let i = 0; i < 8; i++) {
      hash[i] = (hash[i] + oldHash[i]) | 0;
    }
  }

  return hash
    .map((h) => ((h < 0 ? h + maxWord : h) >>> 0).toString(16).padStart(8, "0"))
    .join("");
}

function buildWorkbenchHeader(): Record<string, string> {
  if (!activeWorkbenchToken) return {};
  const proof = sha256Hex(`${activeWorkbenchToken}|aether-ui-v1`).slice(0, 24);
  return { "X-Workbench-Token": `${activeWorkbenchToken}.${proof}` };
}

async function apiFetch<T>(url: string, init?: RequestInit, requireToken = true): Promise<T> {
  const resp = await fetch(url, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(requireToken ? buildWorkbenchHeader() : {}),
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!resp.ok) {
    let detail = `Request failed (${resp.status})`;
    try {
      const data = (await resp.json()) as { detail?: string; message?: string };
      detail = data.message ?? data.detail ?? detail;
    } catch {
      // ignore non-JSON body
    }
    throw new Error(detail);
  }

  return (await resp.json()) as T;
}

export const forensicsApi = {
  bootstrapSession: async () => {
    const res = await apiFetch<InvestigationStatus>(
      "/api/investigation/session",
      { method: "POST" },
      false
    );
    activeWorkbenchToken = res.workbench_token;
    return res;
  },

  getStatus: async () => {
    const res = await apiFetch<InvestigationStatus>("/api/investigation/status", undefined, false);
    activeWorkbenchToken = res.workbench_token;
    return res;
  },

  verifyStage: async (stage: number, answers: Record<string, string>): Promise<VerifyResponse> => {
    const resp = await fetch("/api/investigation/verify", {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
        ...buildWorkbenchHeader(),
      },
      body: JSON.stringify({ stage, answers }),
    });
    const data = (await resp.json()) as VerifyResponse & { detail?: string };
    if (!resp.ok && resp.status !== 429 && resp.status !== 403 && resp.status !== 400) {
      throw new Error(data.detail ?? data.message ?? `Verification failed (${resp.status})`);
    }
    if (resp.status === 403 && data.detail) {
      return { verified: false, stage, message: data.detail };
    }
    return data;
  },

  resetSession: async () => {
    const res = await apiFetch<InvestigationStatus>("/api/investigation/reset", { method: "POST" });
    activeWorkbenchToken = res.workbench_token;
    return res;
  },

  getSummary: () => apiFetch<EvidenceSummary>("/api/evidence/summary"),

  getAuditEvents: (params: Record<string, string | number | boolean | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "" && v !== false) {
        qs.set(k, String(v));
      }
    });
    return apiFetch<{
      total: number;
      page_size: number;
      has_more: boolean;
      next_cursor: string | null;
      items: AuditEvent[];
    }>(`/api/evidence/audit-events?${qs.toString()}`);
  },

  getStorageLogs: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") {
        qs.set(k, String(v));
      }
    });
    return apiFetch<{
      total: number;
      page_size: number;
      has_more: boolean;
      next_cursor: string | null;
      items: StorageLog[];
    }>(`/api/evidence/storage-logs?${qs.toString()}`);
  },

  getResources: (resourceType?: string) => {
    const qs = resourceType ? `?resource_type=${encodeURIComponent(resourceType)}` : "";
    return apiFetch<{ items: CloudResource[] }>(`/api/evidence/resources${qs}`);
  },

  getArtifacts: () => apiFetch<{ items: ForensicArtifact[] }>("/api/evidence/artifacts"),

  downloadArtifact: async (name: string) => {
    const resp = await fetch(`/api/evidence/artifacts/${encodeURIComponent(name)}`, {
      credentials: "include",
      headers: buildWorkbenchHeader(),
    });
    if (!resp.ok) {
      throw new Error(`Artifact download failed (${resp.status})`);
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },

  getSnapshots: (resourceId?: string) => {
    const qs = resourceId ? `?resource_id=${encodeURIComponent(resourceId)}` : "";
    return apiFetch<{ items: ConfigSnapshot[] }>(`/api/evidence/snapshots${qs}`);
  },

  getIdentities: (q?: string, principalType?: string) => {
    const qs = new URLSearchParams();
    if (q) qs.set("q", q);
    if (principalType) qs.set("principal_type", principalType);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<{ items: IAMIdentity[] }>(`/api/iam/identities${suffix}`);
  },

  getPolicies: () => apiFetch<{ items: IAMPolicy[] }>("/api/iam/policies"),

  getTopology: () => apiFetch<TopologyData>("/api/iam/topology"),

  simulateIam: (payload: {
    principal_name: string;
    action: string;
    resource: string;
    context: Record<string, unknown>;
  }) =>
    apiFetch<SimulationResult>("/api/iam/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
