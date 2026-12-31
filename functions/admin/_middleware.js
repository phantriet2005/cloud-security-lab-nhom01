// functions/admin/_middleware.js
export const onRequest = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cookies = request.headers.get("Cookie") || "";
    
    const sessionCookie = cookies.split(";").find(c => c.trim().startsWith("cf_lab_session="));
    
    if (!sessionCookie) {
      return Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302);
    }
    
    const jwt = sessionCookie.split("=")[1];
    
    try {
      const parts = jwt.split(".");
      if (parts.length !== 3) {
        return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
      }
      
      const signatureValid = await verifyJwtSignature(jwt, env.SESSION_SECRET);
      if (!signatureValid) {
        return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
      }
      
      const payloadB64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
      const payloadJson = atob(payloadB64);
      const payload = JSON.parse(payloadJson);
      
      const now = Math.floor(Date.now() / 1000);
      if (payload.exp < now) {
        return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
      }
      
      const allowedUsersStr = env.ALLOWED_USERS || "";
      const allowedUsers = allowedUsersStr.split(",").map(u => u.trim().toLowerCase());
      
      if (!allowedUsers.includes(payload.username.toLowerCase())) {
        return new Response("Forbidden - Bạn không có quyền truy cập khu vực này", {
          status: 403,
          headers: { "Content-Type": "text/plain" }
        });
      }
      
      return;
      
    } catch (error) {
      console.error("Middleware error:", error);
      return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
    }
  }
};

async function verifyJwtSignature(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    
    const key = new TextEncoder().encode(secret);
    const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    
    const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const signature = Uint8Array.from(atob(parts[2].replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    
    return await crypto.subtle.verify("HMAC", cryptoKey, signature, data);
  } catch (e) {
    return false;
  }
}
