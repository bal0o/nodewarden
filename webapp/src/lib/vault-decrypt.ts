import { base64ToBytes, decryptBw, decryptStr } from './crypto';
import { deriveSendKeyParts, looksLikeCipherString } from './app-support';
import { decryptSingleCipher } from './decrypt-cipher';
import type { OrganizationKeys } from './organization-keys';
import type { Cipher, Collection, Folder, Send } from './types';

export interface DecryptVaultCoreArgs {
  folders: Folder[];
  ciphers: Cipher[];
  collections: Collection[];
  organizationKeys: OrganizationKeys;
  symEncKeyB64: string;
  symMacKeyB64: string;
}

export interface DecryptVaultCoreResult {
  folders: Folder[];
  ciphers: Cipher[];
  collections: Collection[];
}

interface KeyBytes {
  enc: Uint8Array;
  mac: Uint8Array;
}

export interface DecryptSendsArgs {
  sends: Send[];
  symEncKeyB64: string;
  symMacKeyB64: string;
  origin: string;
}

async function decryptField(
  value: string | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<string> {
  if (!value || typeof value !== 'string') return '';
  try {
    return await decryptStr(value, enc, mac);
  } catch {
    return looksLikeCipherString(value) ? '' : value;
  }
}

export async function decryptVaultCore(args: DecryptVaultCoreArgs): Promise<DecryptVaultCoreResult> {
  const personalKey: KeyBytes = { enc: base64ToBytes(args.symEncKeyB64), mac: base64ToBytes(args.symMacKeyB64) };
  const organizationKeys = new Map<string, KeyBytes>(
    Object.entries(args.organizationKeys || {}).map(([organizationId, key]) => [
      organizationId,
      { enc: base64ToBytes(key.encB64), mac: base64ToBytes(key.macB64) },
    ])
  );
  const baseKeyFor = (organizationId: string | null | undefined): KeyBytes | null =>
    organizationId ? organizationKeys.get(organizationId) ?? null : personalKey;

  const folders = await Promise.all(
    args.folders.map(async (folder) => ({
      ...folder,
      decName: await decryptField(folder.name, personalKey.enc, personalKey.mac),
    }))
  );

  const collections = await Promise.all(
    (args.collections || []).map(async (collection) => {
      const organizationKey = baseKeyFor(collection.organizationId);
      return {
        ...collection,
        decName: organizationKey ? await decryptField(collection.name, organizationKey.enc, organizationKey.mac) : '',
      };
    })
  );

  const ciphers = await Promise.all(
    args.ciphers.map(async (cipher) => {
      const baseKey = baseKeyFor(cipher.organizationId);
      if (!baseKey) return { ...cipher, decName: '', decNotes: '', unresolved: true };
      return decryptSingleCipher(cipher, baseKey.enc, baseKey.mac);
    })
  );

  return { folders, ciphers, collections };
}

export async function decryptSends(args: DecryptSendsArgs): Promise<Send[]> {
  const userEnc = base64ToBytes(args.symEncKeyB64);
  const userMac = base64ToBytes(args.symMacKeyB64);
  return Promise.all(
    args.sends.map(async (send) => {
      const nextSend: Send = { ...send };
      try {
        if (send.key) {
          const sendKeyRaw = await decryptBw(send.key, userEnc, userMac);
          const derived = await deriveSendKeyParts(sendKeyRaw);
          nextSend.decName = await decryptField(send.name || '', derived.enc, derived.mac);
          nextSend.decNotes = await decryptField(send.notes || '', derived.enc, derived.mac);
          nextSend.decText = await decryptField(send.text?.text || '', derived.enc, derived.mac);
          if (send.file?.fileName) {
            const decFileName = await decryptField(send.file.fileName, derived.enc, derived.mac);
            nextSend.file = {
              ...(send.file || {}),
              fileName: decFileName || send.file.fileName,
            };
          }
          nextSend.decShareKey = btoa(String.fromCharCode(...sendKeyRaw))
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=+$/g, '');
          nextSend.shareUrl = `${args.origin}/#/send/${send.accessId}/${nextSend.decShareKey}`;
        } else {
          nextSend.decName = '';
          nextSend.decNotes = '';
          nextSend.decText = '';
        }
      } catch {
        nextSend.decName = 'Decrypt failed';
      }
      return nextSend;
    })
  );
}
