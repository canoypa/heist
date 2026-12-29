import type { ConsentDescription } from "@cloudflare/workers-oauth-provider";

// クライアントの名前やスコープは、登録したクライアントが自分で決めた文字列なので、すべてエスケープする。
export const escapeHtml = (value: string) =>
  value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

const head = (title: string) => `<!doctype html>
<html lang="ja">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 32rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; }
  button { font-size: 1rem; padding: 0.5rem 1.25rem; margin-right: 0.5rem; }
  code { word-break: break-all; }
</style>`;

const SCOPE_LABELS: Record<string, string> = {
  "vault:read": "ノートを読む",
  "vault:write": "ノートを書き換える・消す",
  offline_access: "ログインしたままにする",
};

export function consentPage(
  details: ConsentDescription,
  handle: string,
): string {
  const name = escapeHtml(details.clientName);
  const origin = details.clientDomain
    ? `<strong>${escapeHtml(details.clientDomain)}</strong> が公開しているアプリです。`
    : "このアプリは自分で名乗っており、名前は確かめられていません。";
  const scopes = details.scope
    .map((scope) => {
      const label = SCOPE_LABELS[scope]
        ? `${SCOPE_LABELS[scope]}（${escapeHtml(scope)}）`
        : escapeHtml(scope);
      return `<li><input type="hidden" name="scope" value="${escapeHtml(scope)}">${label}</li>`;
    })
    .join("");
  return `${head(`${details.clientName} に許可`)}
<h1>${name} に vault へのアクセスを許可しますか？</h1>
<p>${origin}アクセスは <strong>${escapeHtml(details.redirectHost)}</strong> に渡ります。</p>
${details.redirectIsLoopback ? "<p><strong>このコンピューターのアプリに渡ります。</strong>いま自分でログインを始めたときだけ続けてください。</p>" : ""}
<form method="post">
  <input type="hidden" name="handle" value="${escapeHtml(handle)}">
  <ul>${scopes}</ul>
  <p><button name="decision" value="approve">許可して Google でログイン</button><button name="decision" value="deny">やめる</button></p>
</form>`;
}

export function messagePage(
  title: string,
  body: string,
  status: number,
): Response {
  return new Response(
    `${head(title)}\n<h1>${escapeHtml(title)}</h1>\n${body}`,
    {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "X-Frame-Options": "DENY",
      },
    },
  );
}
