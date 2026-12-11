const MULTI_STACK_PRESETS = {
  https: [
    {
      id: "nginx",
      label: "Nginx",
      code: "server {\n  listen 80;\n  server_name _;\n  return 301 https://$host$request_uri;\n}",
    },
    {
      id: "apache",
      label: "Apache",
      code: "RewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^/?(.*) https://%{SERVER_NAME}/$1 [R=301,L]",
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# SSL/TLS -> Edge Certificates:\n# 1. Enable 'Always Use HTTPS' (301 redirect)\n# 2. Set SSL mode to 'Full (strict)'",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: "// Handled automatically on Vercel custom domains.\n// For Next.js middleware/redirect rules, prefer 308 permanent: true.",
    },
  ],
  hsts: [
    {
      id: "nginx",
      label: "Nginx",
      code: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
    },
    {
      id: "apache",
      label: "Apache",
      code: 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# SSL/TLS -> Edge Certificates -> HTTP Strict Transport Security (HSTS)\n# Max Age: 12 months (31536000s), Include Subdomains: On, Preload: On",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json\n{\n  "headers": [{ "source": "/(.*)", "headers": [\n    { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload" }\n  ]}]\n}',
    },
  ],
  csp: [
    {
      id: "nginx",
      label: "Nginx",
      code: "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'\" always;",
    },
    {
      id: "apache",
      label: "Apache",
      code: "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'\"",
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# Rules -> Transform Rules -> Modify Response Header\n# Set static: Content-Security-Policy = default-src 'self'; object-src 'none'; frame-ancestors 'self'",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// next.config.js headers()\n{ key: "Content-Security-Policy", value: "default-src \'self\'; object-src \'none\'; frame-ancestors \'self\'; base-uri \'self\'" }',
    },
  ],
  x_content_type_options: [
    {
      id: "nginx",
      label: "Nginx",
      code: 'add_header X-Content-Type-Options "nosniff" always;',
    },
    {
      id: "apache",
      label: "Apache",
      code: 'Header always set X-Content-Type-Options "nosniff"',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# Rules -> Transform Rules -> Modify Response Header\n# Set static: X-Content-Type-Options = nosniff",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json headers\n{ "key": "X-Content-Type-Options", "value": "nosniff" }',
    },
  ],
  clickjacking: [
    {
      id: "nginx",
      label: "Nginx",
      code: "add_header X-Frame-Options \"SAMEORIGIN\" always;\nadd_header Content-Security-Policy \"frame-ancestors 'self'\" always;",
    },
    {
      id: "apache",
      label: "Apache",
      code: "Header always set X-Frame-Options \"SAMEORIGIN\"\nHeader always merge Content-Security-Policy \"frame-ancestors 'self'\"",
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# Rules -> Transform Rules -> Modify Response Header\n# Set static: X-Frame-Options = SAMEORIGIN",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json headers\n{ "key": "X-Frame-Options", "value": "SAMEORIGIN" }',
    },
  ],
  referrer_policy: [
    {
      id: "nginx",
      label: "Nginx",
      code: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    },
    {
      id: "apache",
      label: "Apache",
      code: 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# Rules -> Transform Rules -> Modify Response Header\n# Set static: Referrer-Policy = strict-origin-when-cross-origin",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json headers\n{ "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" }',
    },
  ],
  permissions_policy: [
    {
      id: "nginx",
      label: "Nginx",
      code: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
    },
    {
      id: "apache",
      label: "Apache",
      code: 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# Rules -> Transform Rules -> Modify Response Header\n# Set static: Permissions-Policy = camera=(), microphone=(), geolocation=()",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json headers\n{ "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }',
    },
  ],
  cross_origin: [
    {
      id: "nginx",
      label: "Nginx",
      code: 'add_header Cross-Origin-Opener-Policy "same-origin" always;\nadd_header Cross-Origin-Resource-Policy "same-origin" always;',
    },
    {
      id: "apache",
      label: "Apache",
      code: 'Header always set Cross-Origin-Opener-Policy "same-origin"\nHeader always set Cross-Origin-Resource-Policy "same-origin"',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "# Rules -> Transform Rules -> Modify Response Header\n# Set Cross-Origin-Opener-Policy = same-origin",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json headers\n{ "key": "Cross-Origin-Opener-Policy", "value": "same-origin" }',
    },
  ],
  exposed_files: [
    {
      id: "nginx",
      label: "Nginx",
      code: "location ~ /\\.(?!well-known) {\n  deny all;\n  return 404;\n}",
    },
    {
      id: "apache",
      label: "Apache",
      code: '<FilesMatch "^\\.(?!well-known)">\n  Require all denied\n</FilesMatch>',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: '# Security -> WAF -> Custom Rule\n(starts_with(http.request.uri.path, "/.git") or http.request.uri.path in {"/.env" "/.DS_Store"})\n# Action: Block',
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: "// Vercel ignores dotfiles by default except public/.\n// Remove .env/.git/.DS_Store from public/ immediately and rotate secrets.",
    },
  ],
  cors_audit: [
    {
      id: "nginx",
      label: "Nginx",
      code: 'if ($http_origin ~* "^https://(app\\.yourdomain\\.com)$") {\n  add_header Access-Control-Allow-Origin $http_origin always;\n  add_header Vary "Origin" always;\n}',
    },
    {
      id: "apache",
      label: "Apache",
      code: 'SetEnvIf Origin "^https://app\\.yourdomain\\.com$" ORIGIN_OK=$0\nHeader always set Access-Control-Allow-Origin "%{ORIGIN_OK}e" env=ORIGIN_OK\nHeader always merge Vary Origin',
    },
    {
      id: "cloudflare",
      label: "Cloudflare",
      code: "// Worker / Transform Rule:\n// Validate request.headers.get('Origin') against an explicit Set before setting ACAO.",
    },
    {
      id: "vercel",
      label: "Vercel / Next.js",
      code: '// vercel.json\n{ "key": "Access-Control-Allow-Origin", "value": "https://app.yourdomain.com" },\n{ "key": "Vary", "value": "Origin" }',
    },
  ],
};

export function getRemediationPresets(finding) {
  if (!finding) return [];
  if (MULTI_STACK_PRESETS[finding.id] && finding.fix_snippet?.code) {
    return MULTI_STACK_PRESETS[finding.id];
  }
  if (finding.fix_snippet?.code) {
    return [
      {
        id: "default",
        label: finding.fix_snippet.label || "RECOMMENDED CONFIG",
        code: finding.fix_snippet.code,
      },
    ];
  }
  return [];
}
