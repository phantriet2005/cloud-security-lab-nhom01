// functions/api/callback.js
export const onRequest = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const reason = url.searchParams.get("reason");
    
    if (!code && !reason) {
      return Response.redirect(`${url.origin}/login.html?reason=oauth_cancelled`, 302);
    }
    
    if (reason) {
      return Response.redirect(`${url.origin}/login.html?reason=${reason}`, 302);
    }
    
    try {
      const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: {
          "Accept": "application/json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          client_id: env.GITHUB_CLIENT_ID,
          client_secret: env.GITHUB_CLIENT_SECRET,
          code: code,
          redirect_uri: `${url.origin}/api/callback`
        })
      });
      
      const tokenData = await tokenResponse.json();
      const accessToken = tokenData.access_token;
      
      if (!accessToken) {
        return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
      }
      
      const userResponse = await fetch("https://api.github.com/user", {
        headers: {
          "Authorization": `token ${accessToken}`,
          "User-Agent": "Cloudflare-Lab"
        }
      });
      
      const userData = await userResponse.json();
      const username = userData.login;
      
      const iat = Math.floor(Date.now() / 1000);
      const exp = iat + 3600;
      
      const header = { alg: "HS256", typ: "JWT" };
      const payload = {
        username: username,
        provider: "github",
        iat: iat,
        exp: exp
      };
      
      const b64Encode = (obj) => btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
      
      const headerB64 = b64Encode(header);
      const payloadB64 = b64Encode(payload);
      
      const key = new TextEncoder().encode(env.SESSION_SECRET);
      const data = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
      
      const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const signature = await crypto.subtle.sign("HMAC", cryptoKey, data);
      const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
      
      const jwt = `${headerB64}.${payloadB64}.${signatureB64}`;
      
      const response = Response.redirect(`${url.origin}/login.html`, 302);
      response.headers.set("Set-Cookie", `cf_lab_session=${jwt}; HttpOnly; Secure; SameSite=Strict; Path=/`);
      
      return response;
      
    } catch (error) {
      console.error("OAuth callback error:", error);
      return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }
  }
};
