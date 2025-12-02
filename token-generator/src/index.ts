import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { nanoid } from "nanoid";

const app = new Hono();

const PORT = parseInt(process.env.PORT || "3000", 10);

// Helper: base64url encode
function base64urlEncode(data: Uint8Array): string {
  const base64 = Buffer.from(data).toString("base64");
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

// Helper: get real client IP (works behind proxies)
function getClientIp(c: {
  req: { header: (name: string) => string | undefined; raw: Request };
}): string {
  // Check common proxy headers
  const xForwardedFor = c.req.header("x-forwarded-for");
  if (xForwardedFor) {
    // X-Forwarded-For can contain multiple IPs, first one is the client
    return xForwardedFor.split(",")[0].trim();
  }

  const xRealIp = c.req.header("x-real-ip");
  if (xRealIp) {
    return xRealIp.trim();
  }

  const cfConnectingIp = c.req.header("cf-connecting-ip");
  if (cfConnectingIp) {
    return cfConnectingIp.trim();
  }

  // Fallback: try to get from socket (though this is limited in Node.js HTTP)
  // In production behind a reverse proxy, headers should always be set
  return "unknown";
}

// Generate JWT token
function generateToken(ip: string, keyName: string, secretKey: string): string {
  const now = Math.floor(Date.now() / 1000);
  const encoder = new TextEncoder();

  // JWT Header
  const header = { alg: "HS256", typ: "JWT" };
  const headerB64 = base64urlEncode(encoder.encode(JSON.stringify(header)));

  // JWT Payload
  const payload = {
    ip,
    key_name: keyName,
    iat: now,
    exp: now + 300, // 5 minutes
    jti: nanoid(),
  };
  const payloadB64 = base64urlEncode(encoder.encode(JSON.stringify(payload)));

  // Signature
  const data = `${headerB64}.${payloadB64}`;
  const secret = encoder.encode(secretKey);
  const signature = hmac(sha256, secret, encoder.encode(data));
  const signatureB64 = base64urlEncode(signature);

  return `${data}.${signatureB64}`;
}

// Validation
interface TokenRequest {
  key_name: string;
  secret_key: string;
}

function isValidRequest(body: unknown): body is TokenRequest {
  return (
    typeof body === "object" &&
    body !== null &&
    "key_name" in body &&
    "secret_key" in body &&
    typeof (body as TokenRequest).key_name === "string" &&
    typeof (body as TokenRequest).secret_key === "string" &&
    (body as TokenRequest).key_name.length > 0 &&
    (body as TokenRequest).secret_key.length > 0
  );
}

// POST /generate - generate token
app.post("/generate", async (c) => {
  try {
    const body = await c.req.json();

    if (!isValidRequest(body)) {
      return c.json(
        {
          success: false,
          error: "Invalid request. Required fields: key_name, secret_key",
        },
        400,
      );
    }

    // Get client IP from request
    const clientIp = getClientIp(c);

    if (clientIp === "unknown") {
      return c.json(
        {
          success: false,
          error: "Could not determine client IP address",
        },
        400,
      );
    }

    const token = generateToken(clientIp, body.key_name, body.secret_key);

    return c.json({
      success: true,
      token,
      ip: clientIp,
    });
  } catch (error) {
    console.error("Error generating token:", error);
    return c.json(
      {
        success: false,
        error: "Internal server error",
      },
      500,
    );
  }
});

// Health check
// app.get("/health", (c) => {
//   return c.json({ status: "ok" });
// });

// Start server
serve(
  {
    fetch: app.fetch,
    port: PORT,
  },
  (info) => {
    console.log(`Server is running on http://localhost:${info.port}`);
  },
);
