// RIJOUL MUSIC - Cloudflare Worker
// Vérification Firebase + tests ML-KEM-768
const ALLOWED_ORIGIN = "https://rijoul-music.vercel.app";
const FIREBASE_API_KEY = "AIzaSyCkiMirg--YtJMCENWm6Ba4qBn7XY55qrQ";
const FIREBASE_PROJECT_ID = "onyx-chat-by-rijoul";
const ADMIN_UID = "K4DFzCs0MVccolAVciX1ViPUBk83";

function corsHeaders(origin) {
  return {
    "Access-Control-Allow-Origin": origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null",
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

async function verifyFirebaseToken(idToken) {
  const response = await fetch(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + FIREBASE_API_KEY,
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
  const status = document.fields &&
    document.fields.status &&
    document.fields.status.stringValue;

  return status === "approved" || status === "rejected" ? status : "pending";
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      if (origin !== ALLOWED_ORIGIN) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    if (url.pathname === "/") {
      if (request.method !== "GET") return json({ error: "Method not allowed" }, 405, origin);
      return json({
        service: "RIJOUL MUSIC CRYPTO",
        status: "online",
        version: "1.2.0",
        postQuantum: "ML-KEM-768",
        authentication: "Firebase verification endpoint ready"
      }, 200, origin);
    }

    if (url.pathname === "/authorize") {
      if (request.method !== "POST") return json({ error: "Method not allowed" }, 405, origin);
      if (origin !== ALLOWED_ORIGIN) return json({ error: "Origin not allowed" }, 403, origin);

      try {
        const body = await request.json();
        const idToken = body && body.idToken;
        if (typeof idToken !== "string" || idToken.length < 100 || idToken.length > 10000) {
          return json({ authorized: false, status: "invalid_token" }, 401, origin);
        }

        const account = await verifyFirebaseToken(idToken);
        if (!account) {
          return json({ authorized: false, status: "invalid_token" }, 401, origin);
        }

        const status = await checkApproval(account.localId, idToken);
        if (status === "forbidden") {
          return json({ authorized: false, status: "not_approved" }, 403, origin);
        }
        if (status === "pending") {
          return json({ authorized: false, status: "pending" }, 403, origin);
        }
        if (status === "rejected") {
          return json({ authorized: false, status: "rejected" }, 403, origin);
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

    if (url.pathname === "/pqc-secret-test") {
      if (request.method !== "GET") return json({ error: "Method not allowed" }, 405, origin);
      try {
        if (!env.MLKEM_PRIVATE_KEY) throw new Error("MLKEM_PRIVATE_KEY secret is missing");
        const binary = atob(env.MLKEM_PRIVATE_KEY.trim());
        const privateBytes = Uint8Array.from(binary, character => character.charCodeAt(0));
        await crypto.subtle.importKey("pkcs8", privateBytes, "ML-KEM-768", false, ["decapsulateBits"]);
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

    if (url.pathname === "/pqc-key-match-test") {
      if (request.method !== "GET") return json({ error: "Method not allowed" }, 405, origin);
      try {
        if (!env.MLKEM_PUBLIC_KEY) throw new Error("MLKEM_PUBLIC_KEY text variable is missing");
        if (!env.MLKEM_PRIVATE_KEY) throw new Error("MLKEM_PRIVATE_KEY secret is missing");

        const decodeBase64 = (value) => {
          const binary = atob(value.trim());
          return Uint8Array.from(binary, character => character.charCodeAt(0));
        };

        const publicBytes = decodeBase64(env.MLKEM_PUBLIC_KEY);
        const privateBytes = decodeBase64(env.MLKEM_PRIVATE_KEY);

        const publicKey = await crypto.subtle.importKey(
          "spki", publicBytes, "ML-KEM-768", false, ["encapsulateBits"]
        );
        const privateKey = await crypto.subtle.importKey(
          "pkcs8", privateBytes, "ML-KEM-768", false, ["decapsulateBits"]
        );

        const encapsulated = await crypto.subtle.encapsulateBits("ML-KEM-768", publicKey);
        const recovered = await crypto.subtle.decapsulateBits(
          "ML-KEM-768", privateKey, encapsulated.ciphertext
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


    if (url.pathname === "/pqc-envelope-test") {
      if (request.method !== "GET") return json({ error: "Method not allowed" }, 405, origin);
      try {
        if (!env.MLKEM_PUBLIC_KEY) throw new Error("MLKEM_PUBLIC_KEY text variable is missing");
        if (!env.MLKEM_PRIVATE_KEY) throw new Error("MLKEM_PRIVATE_KEY secret is missing");

        const decodeBase64 = (value) => {
          const binary = atob(value.trim());
          return Uint8Array.from(binary, character => character.charCodeAt(0));
        };

        const publicBytes = decodeBase64(env.MLKEM_PUBLIC_KEY);
        const privateBytes = decodeBase64(env.MLKEM_PRIVATE_KEY);
        const publicKey = await crypto.subtle.importKey("spki", publicBytes, "ML-KEM-768", false, ["encapsulateBits"]);
        const privateKey = await crypto.subtle.importKey("pkcs8", privateBytes, "ML-KEM-768", false, ["decapsulateBits"]);

        const encapsulated = await crypto.subtle.encapsulateBits("ML-KEM-768", publicKey);
        const sharedSecret = new Uint8Array(encapsulated.sharedKey);
        const recoveredSecret = new Uint8Array(await crypto.subtle.decapsulateBits(
          "ML-KEM-768", privateKey, encapsulated.ciphertext
        ));

        const secretMatches = sharedSecret.length === recoveredSecret.length &&
          sharedSecret.every((value, index) => value === recoveredSecret[index]);
        if (!secretMatches) throw new Error("ML-KEM shared secrets do not match");

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
        const aesKey = await crypto.subtle.deriveKey(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt,
            info: new TextEncoder().encode("RIJOUL-MUSIC-MLKEM768-AESGCM-v1")
          },
          hkdfKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );

        const sample = new TextEncoder().encode("RIJOUL MUSIC - test de chiffrement postquantique");
        const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, sample);
        const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, aesKey, encrypted);
        const recoveredText = new TextDecoder().decode(decrypted);
        if (recoveredText !== new TextDecoder().decode(sample)) {
          throw new Error("AES-GCM round-trip failed");
        }

        return json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "success",
          version: "1.2.0",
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

    if (url.pathname === "/pqc-test") {
      if (request.method !== "GET") return json({ error: "Method not allowed" }, 405, origin);
      try {
        const pair = await crypto.subtle.generateKey("ML-KEM-768", true, ["encapsulateBits", "decapsulateBits"]);
        const publicBytes = await crypto.subtle.exportKey("spki", pair.publicKey);
        const privateBytes = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
        const publicKey = await crypto.subtle.importKey("spki", publicBytes, "ML-KEM-768", true, ["encapsulateBits"]);
        const privateKey = await crypto.subtle.importKey("pkcs8", privateBytes, "ML-KEM-768", true, ["decapsulateBits"]);
        const encapsulated = await crypto.subtle.encapsulateBits("ML-KEM-768", publicKey);
        const recovered = await crypto.subtle.decapsulateBits("ML-KEM-768", privateKey, encapsulated.ciphertext);
        const a = new Uint8Array(encapsulated.sharedKey);
        const b = new Uint8Array(recovered);
        const matches = a.length === b.length && a.every((value, index) => value === b[index]);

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

    return json({ service: "RIJOUL MUSIC CRYPTO", error: "Not found" }, 404, origin);
  }
};
