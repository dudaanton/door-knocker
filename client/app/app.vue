<template>
  <UContainer class="py-8 flex justify-center">
    <UCard class="w-80">
      <template #header>
        <h1 class="text-2xl font-bold">Access Manager</h1>
      </template>

      <div class="space-y-6 flex flex-col w-full items-stretch">
        <!-- IP Address Display -->
        <UFormField label="Your Public IP">
          <div class="flex items-center gap-3">
            <UInput
              v-model="publicIp"
              :disabled="true"
              placeholder="Detected automatically..."
              class="w-full"
              size="lg"
            />
            <UButton
              :loading="loadingIp"
              variant="outline"
              icon="i-heroicons-arrow-path"
              class="w-full"
              @click="fetchPublicIp"
            >
              Refresh
            </UButton>
          </div>
          <template v-if="ipError" #error>
            {{ ipError }}
          </template>
        </UFormField>

        <!-- Server URL -->
        <UFormField label="Server Address" required>
          <UInput
            v-model="serverUrl"
            placeholder="https://example.com"
            size="lg"
            class="w-full"
          />
        </UFormField>

        <!-- Key Name -->
        <UFormField label="Key Name" required>
          <UInput
            v-model="keyName"
            placeholder="my-key"
            size="lg"
            class="w-full"
          />
        </UFormField>

        <!-- Secret Key -->
        <UFormField label="Secret Key" required>
          <UInput
            v-model="secretKey"
            type="password"
            placeholder="Your secret key"
            size="lg"
            class="w-full"
          />
        </UFormField>

        <!-- Submit Button -->
        <div class="flex gap-3">
          <UButton
            :loading="loading"
            :disabled="!canSubmit"
            size="lg"
            block
            class="w-full"
            @click="requestAccess"
          >
            Request Access
          </UButton>
          <UButton
            color="error"
            variant="outline"
            size="lg"
            class="w-full"
            @click="clearStorage"
          >
            Clear
          </UButton>
        </div>

        <!-- Response Display -->
        <UAlert
          v-if="response"
          :color="response.success ? 'success' : 'error'"
          :title="response.success ? 'Success!' : 'Error'"
          :description="response.message"
        />
      </div>
    </UCard>
  </UContainer>
</template>

<script setup lang="ts">
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { nanoid } from "nanoid";

const publicIp = ref<string>("");
const serverUrl = ref<string>("");
const keyName = ref<string>("");
const secretKey = ref<string>("");
const loading = ref<boolean>(false);
const loadingIp = ref<boolean>(false);
const ipError = ref<string>("");
const response = ref<{ success: boolean; message: string } | null>(null);

const STORAGE_KEY = "access-config";

// Computed
const canSubmit = computed(() => {
  return publicIp.value && serverUrl.value && keyName.value && secretKey.value;
});

// Fetch public IP
const fetchPublicIp = async () => {
  loadingIp.value = true;
  ipError.value = "";

  try {
    const resp = await fetch("https://api.ipify.org?format=json");
    const data = await resp.json();
    publicIp.value = data.ip;
  } catch (error) {
    ipError.value = "Failed to get IP address";
    console.error("Failed to fetch IP:", error);
  } finally {
    loadingIp.value = false;
  }
};

// Helper function to encode base64url
const base64urlEncode = (data: Uint8Array): string => {
  const base64 = btoa(String.fromCharCode(...data));
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
};

// Generate and send JWT
const requestAccess = async () => {
  loading.value = true;
  response.value = null;

  try {
    const now = Math.floor(Date.now() / 1000);
    const encoder = new TextEncoder();

    // Create JWT header
    const header = { alg: "HS256", typ: "JWT" };
    const headerB64 = base64urlEncode(encoder.encode(JSON.stringify(header)));

    // Create JWT payload
    const payload = {
      ip: publicIp.value,
      key_name: keyName.value,
      iat: now,
      exp: now + 300, // 5 minutes
      jti: nanoid(),
    };
    const payloadB64 = base64urlEncode(encoder.encode(JSON.stringify(payload)));

    // Create signature
    const data = `${headerB64}.${payloadB64}`;
    const secret = encoder.encode(secretKey.value);
    const signature = hmac(sha256, secret, encoder.encode(data));
    const signatureB64 = base64urlEncode(signature);

    // Combine into final JWT
    const token = `${data}.${signatureB64}`;

    // Send request to server
    const resp = await fetch(serverUrl.value, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ token }),
    });

    if (resp.ok) {
      response.value = {
        success: true,
        message: `Access granted for IP ${publicIp.value}`,
      };
    } else {
      const errorText = await resp.text();
      response.value = {
        success: false,
        message: `Server error: ${resp.status} - ${errorText}`,
      };
    }
  } catch (error) {
    response.value = {
      success: false,
      message: `Error: ${error instanceof Error ? error.message : "Unknown error"}`,
    };
    console.error("Request failed:", error);
  } finally {
    loading.value = false;
  }
};

// LocalStorage operations
const saveToStorage = () => {
  if (import.meta.client) {
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        serverUrl: serverUrl.value,
        keyName: keyName.value,
        secretKey: secretKey.value,
      }),
    );
  }
};

const loadFromStorage = () => {
  if (import.meta.client) {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) {
      try {
        const data = JSON.parse(stored);
        serverUrl.value = data.serverUrl || "";
        keyName.value = data.keyName || "";
        secretKey.value = data.secretKey || "";
      } catch (e) {
        console.error("Failed to parse stored data:", e);
      }
    }
  }
};

const clearStorage = () => {
  if (import.meta.client) {
    localStorage.removeItem(STORAGE_KEY);
    serverUrl.value = "";
    keyName.value = "";
    secretKey.value = "";
    response.value = null;
  }
};

// Watchers for auto-save
watch([serverUrl, keyName, secretKey], () => {
  saveToStorage();
});

// On mount
onMounted(() => {
  loadFromStorage();
  fetchPublicIp();
});
</script>
