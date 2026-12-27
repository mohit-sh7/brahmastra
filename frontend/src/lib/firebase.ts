import { FirebaseApp, getApps, initializeApp } from "firebase/app";
import { Auth, GoogleAuthProvider, getAuth } from "firebase/auth";
import { Firestore, doc, getDocFromServer, getFirestore } from "firebase/firestore";

interface RuntimeFirebaseConfig {
  apiKey: string;
  authDomain: string;
  projectId: string;
  storageBucket: string;
  messagingSenderId: string;
  appId: string;
  firestoreDatabaseId: string;
}

const envConfig: RuntimeFirebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY || "",
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || "",
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || "",
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || "",
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || "",
  appId: import.meta.env.VITE_FIREBASE_APP_ID || "",
  firestoreDatabaseId: import.meta.env.VITE_FIREBASE_DATABASE_ID || "(default)",
};

function hasRequiredConfig(cfg: RuntimeFirebaseConfig): boolean {
  return Boolean(cfg.apiKey && cfg.authDomain && cfg.projectId);
}

export let isFirebaseConfigured = hasRequiredConfig(envConfig);

function createFirebaseHandles(cfg: RuntimeFirebaseConfig, name?: string): {
  app: FirebaseApp;
  db: Firestore;
  auth: Auth;
} {
  const existing = name ? getApps().find((a) => a.name === name) : getApps()[0];
  const app =
    existing ||
    initializeApp(
      {
        apiKey: cfg.apiKey || "demo-api-key",
        authDomain: cfg.authDomain || "",
        projectId: cfg.projectId || "demo-brahmastra",
        storageBucket: cfg.storageBucket || "",
        messagingSenderId: cfg.messagingSenderId || "",
        appId: cfg.appId || "",
      },
      name
    );
  const databaseId = cfg.firestoreDatabaseId || "(default)";
  return {
    app,
    db: getFirestore(app, databaseId),
    auth: getAuth(app),
  };
}

const initial = createFirebaseHandles(envConfig);

// Live ES module bindings updated if config is fetched from /api/backend/firebase/config
export let db: Firestore = initial.db;
export let auth: Auth = initial.auth;
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: "select_account" });

let initPromise: Promise<boolean> | null = null;

export function ensureFirebaseInitialized(): Promise<boolean> {
  if (isFirebaseConfigured) {
    return Promise.resolve(true);
  }
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const res = await fetch("/api/backend/firebase/config", { cache: "no-store" });
        if (!res.ok) return false;
        const data = (await res.json()) as Partial<RuntimeFirebaseConfig> & {
          configured?: boolean;
        };
        if (!data.configured || !data.apiKey || !data.authDomain || !data.projectId) {
          return false;
        }
        const liveConfig: RuntimeFirebaseConfig = {
          apiKey: data.apiKey,
          authDomain: data.authDomain,
          projectId: data.projectId,
          storageBucket: data.storageBucket || "",
          messagingSenderId: data.messagingSenderId || "",
          appId: data.appId || "",
          firestoreDatabaseId: data.firestoreDatabaseId || "(default)",
        };
        const handles = createFirebaseHandles(liveConfig, "brahmastra-live");
        db = handles.db;
        auth = handles.auth;
        isFirebaseConfigured = true;
        void testConnection();
        return true;
      } catch {
        return false;
      }
    })();
  }
  return initPromise;
}

export enum OperationType {
  CREATE = "create",
  UPDATE = "update",
  DELETE = "delete",
  LIST = "list",
  GET = "get",
  WRITE = "write",
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid ?? null,
      email: auth.currentUser?.email ?? null,
      emailVerified: auth.currentUser?.emailVerified ?? null,
      isAnonymous: auth.currentUser?.isAnonymous ?? null,
      tenantId: auth.currentUser?.tenantId ?? null,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error("Firestore Error: ", JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  try {
    await getDocFromServer(doc(db, "test", "connection"));
  } catch (error) {
    if (error instanceof Error && error.message.includes("the client is offline")) {
      console.error("Please check your Firebase configuration.");
    }
  }
}

if (import.meta.env.VITE_FIREBASE_API_KEY) {
  void testConnection();
}
