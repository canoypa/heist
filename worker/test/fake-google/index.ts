// 認可コードに入れた { sub, nonce, aud } をそのまま ID トークンにして返す。署名は付けない。
const b64url = (value: string) =>
  btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export default {
  async fetch(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());
    const code = form.get("code");
    if (!code || !form.get("code_verifier"))
      return new Response("bad request", { status: 400 });
    const { sub, nonce } = JSON.parse(atob(code)) as {
      sub: string;
      nonce: string;
    };
    const claims = {
      iss: "https://accounts.google.com",
      aud: form.get("client_id"),
      sub,
      nonce,
      exp: Math.floor(Date.now() / 1000) + 600,
    };
    const idToken = `${b64url(JSON.stringify({ alg: "none" }))}.${b64url(JSON.stringify(claims))}.`;
    return Response.json({
      id_token: idToken,
      access_token: "unused",
      token_type: "Bearer",
    });
  },
};
