// functions/api/login.js
export const onRequest = {
  async fetch(request, env) {
    const clientId = env.GITHUB_CLIENT_ID;
    const redirectUri = `${new URL(request.url).origin}/api/callback`;
    const scope = "user:email";
    
    const githubAuthUrl = `https://github.com/login/oauth/authorize?client_id=${clientId}&redirect_uri=${redirectUri}&scope=${scope}`;
    
    return Response.redirect(githubAuthUrl, 302);
  }
};
