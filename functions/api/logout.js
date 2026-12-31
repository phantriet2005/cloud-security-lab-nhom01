// functions/api/logout.js
export const onRequest = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const response = Response.redirect(`${url.origin}/`, 302);
    response.headers.set("Set-Cookie", `cf_lab_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`);
    return response;
  }
};
