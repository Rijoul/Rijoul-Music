
// RIJOUL MUSIC - Cloudflare Worker
// Firebase authorization + ML-KEM-768 encrypted application delivery

const ALLOWED_ORIGIN = "https://rijoul-music.vercel.app";
const FIREBASE_API_KEY = "AIzaSyCkiMirg--YtJMCENWm6Ba4qBn7XY55qrQ";
const FIREBASE_PROJECT_ID = "onyx-chat-by-rijoul";
const ADMIN_UID = "K4DFzCs0MVccolAVciX1ViPUBk83";

const AUTHORIZED_UIDS = [
  "16HxZXSHQGTcvv7CjI11QuB9sQO2",
  "hDdNAEiPHZMKyNTFuoQxtpytSKg1",
  "iVnOG54PqCarLNTsVsP2ezQ728Z2",
  "txL6wMjSjvgzmj5EnmBqHW2bPe53",
  "qjyyTAFGfEhkVcg0YsNw2i0hEvh2",
  "rW8d3wazkfMSYoaspF6CUE3T0tr2",
  "z61L5xCAc5ZxsTVfl82Lr0HnY1P2",
  "i2cS1WDcObbDXJ02sCLkX2gugut2"
];

const ENCRYPTED_FILE_URL =
  "https://raw.githubusercontent.com/Rijoul/Rijoul-Music/main/app-code.enc.json";

const HKDF_INFO = "RIJOUL-MUSIC-MLKEM768-AESGCM-v1";

function corsHeaders(origin) {
  return {
    "Access-Control-Allow-Origin":
      origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(origin)
    }
  });
}

function htmlResponse(html, origin) {
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Pragma": "no-cache",
      "X-Content-Type-Options": "nosniff",
      ...corsHeaders(origin)
    }
  });
}

function decodeBase64(value) {
  if (typeof value !== "string" || !value.length) {
    throw new Error("INVALID_BASE64");
  }

  const binary = atob(value);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function encodeBase64(value) {
  let binary = "";
  for (const byte of new Uint8Array(value)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function verifyFirebaseToken(idToken) {
  const response = await fetch(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" +
      FIREBASE_API_KEY,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    }
  );

  if (!response.ok) return null;

  const data = await response.json();
  const account = data && data.users && data.users[0];

  if (!account || !account.localId || account.disabled) return null;

  return account;
}

async function checkApproval(uid, idToken) {
  if (uid === ADMIN_UID) return "approved";

  if (AUTHORIZED_UIDS.includes(uid)) return "approved";

  const documentUrl =
    "https://firestore.googleapis.com/v1/projects/" +
    FIREBASE_PROJECT_ID +
    "/databases/(default)/documents/musicAccess/" +
    encodeURIComponent(uid);

  const response = await fetch(documentUrl, {
    headers: { "Authorization": "Bearer " + idToken }
  });

  if (response.status === 404) return "pending";
  if (response.status === 403) return "forbidden";
  if (!response.ok) throw new Error("FIRESTORE_CHECK_FAILED");

  const document = await response.json();

  const status =
    document.fields &&
    document.fields.status &&
    document.fields.status.stringValue;

  return status === "approved" || status === "rejected"
    ? status
    : "pending";
}

async function authorizeRequest(request, origin) {
  if (origin !== ALLOWED_ORIGIN) {
    return { error: json({ error: "Origin not allowed" }, 403, origin) };
  }

  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return {
      error: json({ authorized: false, status: "invalid_token" }, 401, origin)
    };
  }

  const idToken = match[1];

  if (idToken.length < 100 || idToken.length > 10000) {
    return {
      error: json({ authorized: false, status: "invalid_token" }, 401, origin)
    };
  }

  const account = await verifyFirebaseToken(idToken);

  if (!account) {
    return {
      error: json({ authorized: false, status: "invalid_token" }, 401, origin)
    };
  }

  const status = await checkApproval(account.localId, idToken);

  if (status !== "approved") {
    return {
      error: json(
        { authorized: false, status },
        status === "pending" ? 403 : 403,
        origin
      )
    };
  }

  return { account };
}

async function decryptApplication(env) {
  if (!env.MLKEM_PRIVATE_KEY) {
    throw new Error("PRIVATE_KEY_MISSING");
  }

  // Retrieve the encrypted application from a fixed public URL.
  const response = await fetch(ENCRYPTED_FILE_URL, {
    headers: { "Accept": "application/json" },
    cf: { cacheTtl: 0, cacheEverything: false }
  });

  if (!response.ok) {
    throw new Error("ENCRYPTED_FILE_UNAVAILABLE");
  }

  const contentLength = Number(response.headers.get("Content-Length") || 0);

  if (contentLength > 5 * 1024 * 1024) {
    throw new Error("ENCRYPTED_FILE_TOO_LARGE");
  }

  const envelope = await response.json();

  if (
    !envelope ||
    envelope.version !== 1 ||
    envelope.algorithm !== "ML-KEM-768" ||
    envelope.kdf !== "HKDF-SHA-256" ||
    envelope.cipher !== "AES-256-GCM"
  ) {
    throw new Error("INVALID_ENVELOPE");
  }

  const kemCiphertext = decodeBase64(envelope.kemCiphertext);
  const salt = decodeBase64(envelope.salt);
  const nonce = decodeBase64(envelope.nonce);
  const ciphertext = decodeBase64(envelope.ciphertext);

  if (
    kemCiphertext.length !== 1088 ||
    salt.length !== 16 ||
    nonce.length !== 12 ||
    ciphertext.length < 16 ||
    ciphertext.length > 5 * 1024 * 1024
  ) {
    throw new Error("INVALID_ENVELOPE_LENGTH");
  }

  // Import the private ML-KEM-768 key from Cloudflare Secret.
  const privateBytes = decodeBase64(env.MLKEM_PRIVATE_KEY.trim());

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    privateBytes,
    "ML-KEM-768",
    false,
    ["decapsulateBits"]
  );

  // Recover the shared secret.
  const sharedSecret = await crypto.subtle.decapsulateBits(
    "ML-KEM-768",
    privateKey,
    kemCiphertext
  );

  // Derive the AES-256-GCM key.
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    sharedSecret,
    "HKDF",
    false,
    ["deriveKey"]
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: new TextEncoder().encode(HKDF_INFO)
    },
    hkdfKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["decrypt"]
  );

  // Decrypt the original HTML source.
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      tagLength: 128
    },
    aesKey,
    ciphertext
  );

  const html = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);

  if (
    !html.startsWith("<!DOCTYPE html>") ||
    !html.includes("</html>")
  ) {
    throw new Error("INVALID_HTML");
  }

  return html;
}


function encodeBase64Url(value) {
  const base64 = encodeBase64(value);
  return base64.split('+').join('-').split('/').join('_').replace(/=+$/, '');
}

async function createOfflineTicket(env, uid) {
  if (!env.MLDSA_PRIVATE_KEY) {
    throw new Error('MLDSA_PRIVATE_KEY_MISSING');
  }

  const privateBytes = decodeBase64(env.MLDSA_PRIVATE_KEY.trim());
  const privateKey = await crypto.subtle.importKey(
    'pkcs8', privateBytes, 'ML-DSA-65', false, ['sign']
  );

  const now = Date.now();
  const payload = {
    version: 1,
    algorithm: 'ML-DSA-65',
    service: 'RIJOUL MUSIC',
    uid,
    issuedAt: now,
    expiresAt: now + 7 * 24 * 60 * 60 * 1000
  };

  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  const signature = await crypto.subtle.sign('ML-DSA-65', privateKey, payloadBytes);

  return {
    payload: encodeBase64Url(payloadBytes),
    signature: encodeBase64(signature),
    algorithm: 'ML-DSA-65'
  };
}

async function testMlDsaSecret(env) {
  if (!env.MLDSA_PRIVATE_KEY) {
    throw new Error("MLDSA_PRIVATE_KEY_MISSING");
  }

  const privateBytes = decodeBase64(env.MLDSA_PRIVATE_KEY.trim());

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    privateBytes,
    "ML-DSA-65",
    false,
    ["sign"]
  );

  const message = new TextEncoder().encode(
    "RIJOUL MUSIC - ML-DSA-65 secret test"
  );

  const signature = await crypto.subtle.sign(
    "ML-DSA-65",
    privateKey,
    message
  );

  return {
    algorithm: "ML-DSA-65",
    privateKeyImport: "success",
    signing: "success",
    signatureLength: signature.byteLength
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      if (origin !== ALLOWED_ORIGIN) {
        return new Response(null, { status: 403 });
      }

      return new Response(null, {
        status: 204,
        headers: corsHeaders(origin)
      });
    }

    if (url.pathname === "/") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      return json({
        service: "RIJOUL MUSIC CRYPTO",
        status: "online",
        version: "1.3.0",
        postQuantum: "ML-KEM-768",
        authentication: "Firebase",
        encryptedDelivery: true
      }, 200, origin);
    }

    // Firebase authorization endpoint.
    if (url.pathname === "/authorize") {
      if (request.method !== "POST") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      if (origin !== ALLOWED_ORIGIN) {
        return json({ error: "Origin not allowed" }, 403, origin);
      }

      try {
        const body = await request.json();
        const idToken = body && body.idToken;

        if (
          typeof idToken !== "string" ||
          idToken.length < 100 ||
          idToken.length > 10000
        ) {
          return json(
            { authorized: false, status: "invalid_token" },
            401,
            origin
          );
        }

        const account = await verifyFirebaseToken(idToken);

        if (!account) {
          return json(
            { authorized: false, status: "invalid_token" },
            401,
            origin
          );
        }

        const status = await checkApproval(account.localId, idToken);

        if (status !== "approved") {
          return json(
            { authorized: false, status },
            403,
            origin
          );
        }

        return json({
          authorized: true,
          status: "approved",
          uid: account.localId
        }, 200, origin);

      } catch (error) {
        return json({
          authorized: false,
          status: "verification_error",
          message: error instanceof Error ? error.message : String(error)
        }, 500, origin);
      }
    }

    // Test: ML-DSA-65 private signing key availability.
    if (url.pathname === "/mldsa-secret-test") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      if (origin !== ALLOWED_ORIGIN) {
        return json({ error: "Origin not allowed" }, 403, origin);
      }

      try {
        const result = await testMlDsaSecret(env);

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "success",
          ...result
        }, 200, origin);

      } catch (error) {
        console.error(
          "MLDSA_SECRET_TEST_ERROR:",
          error instanceof Error ? error.message : String(error)
        );

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "error",
          message: error instanceof Error ? error.message : String(error)
        }, 500, origin);
      }
    }

    // Issue a signed seven-day offline authorization ticket.
    if (url.pathname === '/offline-ticket') {
      if (request.method !== 'POST') {
        return json({ error: 'Method not allowed' }, 405, origin);
      }

      try {
        const authorization = await authorizeRequest(request, origin);
        if (authorization.error) return authorization.error;

        const ticket = await createOfflineTicket(env, authorization.account.localId);
        return json({ authorized: true, status: 'approved', ticket }, 200, origin);
      } catch (error) {
        console.error('OFFLINE_TICKET_ERROR:', error instanceof Error ? error.message : String(error));
        return json({ authorized: false, status: 'offline_ticket_error' }, 500, origin);
      }
    }

    // NEW: Authorized encrypted application delivery.
    if (url.pathname === "/app-code") {
      if (request.method !== "POST") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      try {
        const authorization = await authorizeRequest(request, origin);

        if (authorization.error) {
          return authorization.error;
        }

        const html = await decryptApplication(env);

        return htmlResponse(html, origin);

      } catch (error) {
        // Detailed information stays in Worker logs.
        console.error(
          "APP_CODE_ERROR:",
          error instanceof Error ? error.message : String(error)
        );

        return json({
          error: "Application delivery failed",
          status: "app_code_error"
        }, 500, origin);
      }
    }

    // Test: private key availability.
    if (url.pathname === "/pqc-secret-test") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      try {
        if (!env.MLKEM_PRIVATE_KEY) {
          throw new Error("MLKEM_PRIVATE_KEY secret is missing");
        }

        const privateBytes = decodeBase64(env.MLKEM_PRIVATE_KEY.trim());

        await crypto.subtle.importKey(
          "pkcs8",
          privateBytes,
          "ML-KEM-768",
          false,
          ["decapsulateBits"]
        );

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "success",
          algorithm: "ML-KEM-768",
          privateKeySecret: "available",
          privateKeyImport: "success"
        }, 200, origin);

      } catch (error) {
        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "error",
          algorithm: "ML-KEM-768",
          privateKeySecret: env.MLKEM_PRIVATE_KEY ? "present" : "missing",
          message: error instanceof Error ? error.message : String(error)
        }, 500, origin);
      }
    }

    // Test: public/private key matching.
    if (url.pathname === "/pqc-key-match-test") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      try {
        if (!env.MLKEM_PUBLIC_KEY) {
          throw new Error("MLKEM_PUBLIC_KEY text variable is missing");
        }

        if (!env.MLKEM_PRIVATE_KEY) {
          throw new Error("MLKEM_PRIVATE_KEY secret is missing");
        }

        const publicBytes = decodeBase64(env.MLKEM_PUBLIC_KEY);
        const privateBytes = decodeBase64(env.MLKEM_PRIVATE_KEY);

        const publicKey = await crypto.subtle.importKey(
          "spki",
          publicBytes,
          "ML-KEM-768",
          false,
          ["encapsulateBits"]
        );

        const privateKey = await crypto.subtle.importKey(
          "pkcs8",
          privateBytes,
          "ML-KEM-768",
          false,
          ["decapsulateBits"]
        );

        const encapsulated = await crypto.subtle.encapsulateBits(
          "ML-KEM-768",
          publicKey
        );

        const recovered = await crypto.subtle.decapsulateBits(
          "ML-KEM-768",
          privateKey,
          encapsulated.ciphertext
        );

        const a = new Uint8Array(encapsulated.sharedKey);
        const b = new Uint8Array(recovered);

        const matches = a.length === b.length &&
          a.every((value, index) => value === b[index]);

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: matches ? "success" : "key_mismatch",
          algorithm: "ML-KEM-768",
          publicKeyImport: "success",
          privateKeyImport: "success",
          keyPairMatches: matches,
          publicKeyLength: publicBytes.byteLength,
          privateKeyLength: privateBytes.byteLength,
          ciphertextLength: new Uint8Array(encapsulated.ciphertext).length
        }, matches ? 200 : 409, origin);

      } catch (error) {
        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "error",
          algorithm: "ML-KEM-768",
          message: error instanceof Error ? error.message : String(error)
        }, 500, origin);
      }
    }

    // Test: complete ML-KEM + HKDF + AES-GCM round trip.
    if (url.pathname === "/pqc-envelope-test") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      try {
        if (!env.MLKEM_PUBLIC_KEY || !env.MLKEM_PRIVATE_KEY) {
          throw new Error("ML-KEM key configuration is missing");
        }

        const publicBytes = decodeBase64(env.MLKEM_PUBLIC_KEY);
        const privateBytes = decodeBase64(env.MLKEM_PRIVATE_KEY);

        const publicKey = await crypto.subtle.importKey(
          "spki",
          publicBytes,
          "ML-KEM-768",
          false,
          ["encapsulateBits"]
        );

        const privateKey = await crypto.subtle.importKey(
          "pkcs8",
          privateBytes,
          "ML-KEM-768",
          false,
          ["decapsulateBits"]
        );

        const encapsulated = await crypto.subtle.encapsulateBits(
          "ML-KEM-768",
          publicKey
        );

        const sharedSecret = new Uint8Array(encapsulated.sharedKey);

        const recoveredSecret = new Uint8Array(
          await crypto.subtle.decapsulateBits(
            "ML-KEM-768",
            privateKey,
            encapsulated.ciphertext
          )
        );

        const secretMatches =
          sharedSecret.length === recoveredSecret.length &&
          sharedSecret.every((value, index) => value === recoveredSecret[index]);

        if (!secretMatches) {
          throw new Error("ML-KEM shared secrets do not match");
        }

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const nonce = crypto.getRandomValues(new Uint8Array(12));

        const hkdfKey = await crypto.subtle.importKey(
          "raw",
          sharedSecret,
          "HKDF",
          false,
          ["deriveKey"]
        );

        const aesKey = await crypto.subtle.deriveKey(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt,
            info: new TextEncoder().encode(HKDF_INFO)
          },
          hkdfKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );

        const sample = new TextEncoder().encode(
          "RIJOUL MUSIC - test de chiffrement postquantique"
        );

        const encrypted = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonce },
          aesKey,
          sample
        );

        const decrypted = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: nonce },
          aesKey,
          encrypted
        );

        const recoveredText = new TextDecoder().decode(decrypted);

        if (recoveredText !== new TextDecoder().decode(sample)) {
          throw new Error("AES-GCM round-trip failed");
        }

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "success",
          version: "1.3.0",
          algorithm: "ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM",
          keyPairMatches: true,
          encryption: "success",
          decryption: "success",
          roundTrip: true,
          kemCiphertextLength: new Uint8Array(encapsulated.ciphertext).length,
          saltLength: salt.length,
          nonceLength: nonce.length,
          encryptedLength: new Uint8Array(encrypted).length
        }, 200, origin);

      } catch (error) {
        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "error",
          algorithm: "ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM",
          message: error instanceof Error ? error.message : String(error)
        }, 500, origin);
      }
    }

    // Test: native ML-KEM-768 support.
    if (url.pathname === "/pqc-test") {
      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }

      try {
        const pair = await crypto.subtle.generateKey(
          "ML-KEM-768",
          true,
          ["encapsulateBits", "decapsulateBits"]
        );

        const publicBytes = await crypto.subtle.exportKey(
          "spki",
          pair.publicKey
        );

        const privateBytes = await crypto.subtle.exportKey(
          "pkcs8",
          pair.privateKey
        );

        const publicKey = await crypto.subtle.importKey(
          "spki",
          publicBytes,
          "ML-KEM-768",
          true,
          ["encapsulateBits"]
        );

        const privateKey = await crypto.subtle.importKey(
          "pkcs8",
          privateBytes,
          "ML-KEM-768",
          true,
          ["decapsulateBits"]
        );

        const encapsulated = await crypto.subtle.encapsulateBits(
          "ML-KEM-768",
          publicKey
        );

        const recovered = await crypto.subtle.decapsulateBits(
          "ML-KEM-768",
          privateKey,
          encapsulated.ciphertext
        );

        const a = new Uint8Array(encapsulated.sharedKey);
        const b = new Uint8Array(recovered);

        const matches = a.length === b.length &&
          a.every((value, index) => value === b[index]);

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: matches ? "success" : "failed",
          algorithm: "ML-KEM-768",
          supported: true,
          sharedSecretsMatch: matches,
          publicKeyLength: publicBytes.byteLength,
          privateKeyLength: privateBytes.byteLength,
          ciphertextLength: new Uint8Array(encapsulated.ciphertext).length
        }, 200, origin);

      } catch (error) {
        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "error",
          algorithm: "ML-KEM-768",
          supported: false,
          message: error instanceof Error ? error.message : String(error)
        }, 500, origin);
      }
    }

    return json({
      service: "RIJOUL MUSIC CRYPTO",
      error: "Not found"
    }, 404, origin);
  }
};
