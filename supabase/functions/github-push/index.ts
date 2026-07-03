// Supabase Edge Function: github-push
//
// Ajoute ou met à jour un lot de fichiers dans un dépôt GitHub via l'API
// Contents, en s'authentifiant avec un jeton personnel stocké en secret de
// projet Supabase. Sert de contournement lorsque le connecteur GitHub direct
// (ou le MCP Supabase) n'a pas les droits d'écriture nécessaires : le jeton
// utilisé ici est le jeton personnel de l'utilisateur, indépendant de toute
// intégration tierce.
//
// Secrets de projet requis (Supabase Dashboard > Edge Functions > Secrets) :
//   LINKBIO_GITHUB_TOKEN  - jeton d'accès personnel GitHub (scope "repo")
//   LINKBIO_GITHUB_REPO   - dépôt cible, au format "owner/repo"
//
// Requête attendue (POST, authentifiée par la clé anon/service du projet
// Supabase, vérification JWT standard non désactivée) :
//   {
//     "branch": "main",                 // optionnel, défaut : branche par défaut du dépôt
//     "message": "Commit message",
//     "files": [
//       { "path": "chemin/relatif.py", "content": "contenu texte UTF-8" },
//       { "path": "chemin/binaire.docx", "content": "<base64>", "encoding": "base64" }
//     ]
//   }
//
// Réponse : { "results": [ { "path", "status": "created"|"updated"|"error", "error"? } ] }

const GITHUB_API = "https://api.github.com";

interface FileInput {
  path: string;
  content: string;
  encoding?: "utf-8" | "base64";
}

interface PushRequest {
  branch?: string;
  message: string;
  files: FileInput[];
}

interface FileResult {
  path: string;
  status: "created" | "updated" | "error";
  error?: string;
}

function toBase64(content: string, encoding: "utf-8" | "base64"): string {
  if (encoding === "base64") {
    return content;
  }
  const bytes = new TextEncoder().encode(content);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function githubRequest(
  path: string,
  token: string,
  init: RequestInit = {},
): Promise<Response> {
  return fetch(`${GITHUB_API}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "ivsa-github-push-function",
      ...(init.headers ?? {}),
    },
  });
}

async function resolveDefaultBranch(repo: string, token: string): Promise<string> {
  const response = await githubRequest(`/repos/${repo}`, token);
  if (!response.ok) {
    throw new Error(
      `Impossible de résoudre la branche par défaut de ${repo} : ${response.status} ${await response.text()}`,
    );
  }
  const data = await response.json();
  return data.default_branch as string;
}

async function getExistingFileSha(
  repo: string,
  path: string,
  branch: string,
  token: string,
): Promise<string | null> {
  const response = await githubRequest(
    `/repos/${repo}/contents/${encodeURIComponent(path)}?ref=${encodeURIComponent(branch)}`,
    token,
  );
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Lecture du fichier existant échouée (${response.status}) : ${await response.text()}`);
  }
  const data = await response.json();
  return typeof data.sha === "string" ? data.sha : null;
}

async function putFile(
  repo: string,
  file: FileInput,
  branch: string,
  message: string,
  token: string,
): Promise<FileResult> {
  try {
    const encoding = file.encoding ?? "utf-8";
    const existingSha = await getExistingFileSha(repo, file.path, branch, token);

    const response = await githubRequest(
      `/repos/${repo}/contents/${encodeURIComponent(file.path)}`,
      token,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message,
          content: toBase64(file.content, encoding),
          branch,
          ...(existingSha ? { sha: existingSha } : {}),
        }),
      },
    );

    if (!response.ok) {
      const body = await response.text();
      return { path: file.path, status: "error", error: `${response.status} ${body}` };
    }

    return { path: file.path, status: existingSha ? "updated" : "created" };
  } catch (error) {
    return { path: file.path, status: "error", error: String(error) };
  }
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Méthode non autorisée, utiliser POST." }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  const token = Deno.env.get("LINKBIO_GITHUB_TOKEN");
  const repo = Deno.env.get("LINKBIO_GITHUB_REPO");

  if (!token || !repo) {
    return new Response(
      JSON.stringify({
        error: "Secrets LINKBIO_GITHUB_TOKEN et/ou LINKBIO_GITHUB_REPO absents du projet Supabase.",
      }),
      { status: 500, headers: { "Content-Type": "application/json" } },
    );
  }

  let payload: PushRequest;
  try {
    payload = await req.json();
  } catch {
    return new Response(JSON.stringify({ error: "Corps de requête JSON invalide." }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  if (!payload.message || !Array.isArray(payload.files) || payload.files.length === 0) {
    return new Response(
      JSON.stringify({ error: "Champs requis manquants : 'message' et 'files' (tableau non vide)." }),
      { status: 400, headers: { "Content-Type": "application/json" } },
    );
  }

  try {
    const branch = payload.branch ?? (await resolveDefaultBranch(repo, token));
    const results: FileResult[] = [];
    for (const file of payload.files) {
      results.push(await putFile(repo, file, branch, payload.message, token));
    }

    const hasErrors = results.some((r) => r.status === "error");
    return new Response(JSON.stringify({ branch, results }), {
      status: hasErrors ? 207 : 200,
      headers: { "Content-Type": "application/json" },
    });
  } catch (error) {
    return new Response(JSON.stringify({ error: String(error) }), {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  }
});
