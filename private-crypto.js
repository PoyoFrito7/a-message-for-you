
 // Private message cryptography, version 1. No network or persistent storage.
const ITERATIONS = 600000;
const VERSION = 1;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const VERIFIER = 'A Message For You: private space v1';

function encode64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function decode64(value, length) {
  if (typeof value !== 'string' || value.length > 2048) throw new Error('Invalid encoding');
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  if (encode64(bytes) !== value || (length !== undefined && bytes.length !== length)) throw new Error('Invalid encoding');
  return bytes;
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function aad(userId, purpose) {
  if (typeof userId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(userId)) throw new Error('Invalid account ID');
  return encoder.encode(JSON.stringify(['a-message-for-you', VERSION, userId.toLowerCase(), purpose]));
}

async function deriveKey(passphrase, salt) {
  if (typeof passphrase !== 'string' || !passphrase.length) throw new Error('Passphrase required');
  const bytes = encoder.encode(passphrase);
  try {
    const material = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:ITERATIONS, hash:'SHA-256'}, material, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
  } finally { bytes.fill(0); }
}

async function seal(key, text, userId, purpose) {
  const iv = randomBytes(12);
  const bytes = encoder.encode(text);
  try {
    const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM', iv, additionalData:aad(userId,purpose), tagLength:128}, key, bytes);
    return {iv:encode64(iv), ciphertext:encode64(new Uint8Array(ciphertext))};
  } finally { bytes.fill(0); }
}

async function unseal(key, iv, ciphertext, userId, purpose) {
  const bytes = decode64(ciphertext);
  if (bytes.length < 16) throw new Error('Invalid ciphertext');
  const plain = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM', iv:decode64(iv,12), additionalData:aad(userId,purpose), tagLength:128}, key, bytes));
  try { return decoder.decode(plain); } finally { plain.fill(0); }
}

export async function createPrivateSpace(passphrase, userId) {
  aad(userId,'verifier');
  const salt = randomBytes(16);
  const key = await deriveKey(passphrase,salt);
  const verifier = await seal(key,VERIFIER,userId,'verifier');
  return {key, settings:{user_id:userId, salt:encode64(salt), verifier_iv:verifier.iv, encrypted_verifier:verifier.ciphertext}};
}

export async function unlockPrivateSpace(passphrase, settings, userId) {
  if (!settings || settings.user_id !== userId || settings.kdf_iterations !== ITERATIONS || settings.encryption_version !== VERSION) throw new Error('Invalid or unsupported encryption settings');
  const key = await deriveKey(passphrase,decode64(settings.salt,16));
  const verifier = await unseal(key,settings.verifier_iv,settings.encrypted_verifier,userId,'verifier');
  if (verifier !== VERIFIER) throw new Error('Unable to unlock private space');
  return key;
}

function validateMessage(text) {
  if (typeof text !== 'string' || !text.trim() || Array.from(text).length > 100) throw new Error('Message must contain 1–100 characters');
}

export async function encryptPrivateMessage(key, text, userId) {
  validateMessage(text);
  return JSON.stringify({v:VERSION,...await seal(key,text,userId,'message')});
}

export async function decryptPrivateMessage(key, encryptedMessage, userId) {
  if (typeof encryptedMessage !== 'string' || encryptedMessage.length > 2048) throw new Error('Invalid encrypted message');
  const data = JSON.parse(encryptedMessage);
  if (!data || data.v !== VERSION) throw new Error('Unsupported encryption version');
  const text = await unseal(key,data.iv,data.ciphertext,userId,'message');
  validateMessage(text);
  return text;
}
