import {
  ReactNode,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { User, onAuthStateChanged, signInWithPopup, signOut } from "firebase/auth";
import {
  auth,
  ensureFirebaseInitialized,
  googleProvider,
  isFirebaseConfigured,
} from "@/src/lib/firebase";

interface FirebaseContextValue {
  user: User | null;
  authReady: boolean;
  isSigningIn: boolean;
  isFirebaseConfigured: boolean;
  authError: string | null;
  signInWithGoogle: () => Promise<void>;
  signOutUser: () => Promise<void>;
  clearAuthError: () => void;
}

const FirebaseContext = createContext<FirebaseContextValue | undefined>(undefined);

function formatAuthError(error: unknown): string | null {
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? String((error as { code?: unknown }).code || "")
      : "";
  const msg =
    error instanceof Error ? error.message : "Google sign-in could not be completed.";
  const combined = `${code} ${msg}`;

  console.error("[Brahmastra Firebase Auth]", { code, message: msg });

  if (combined.includes("auth/popup-closed-by-user") || combined.includes("auth/cancelled-popup-request")) {
    return null;
  }
  if (combined.includes("auth/popup-blocked")) {
    return "Sign-in popup was blocked by your browser. Please allow popups for this site and try again.";
  }
  if (combined.includes("auth/unauthorized-domain")) {
    return `This domain (${window.location.hostname}) is not authorized in Firebase Auth. Add it under Firebase Console → Authentication → Settings → Authorized domains.`;
  }
  if (combined.includes("auth/operation-not-allowed")) {
    return "Google Sign-In is disabled in your Firebase project. Enable it under Firebase Console → Authentication → Sign-in method.";
  }
  if (combined.includes("auth/api-key-not-valid") || combined.includes("auth/invalid-api-key")) {
    return "Firebase API key is missing or invalid. Check the backend Firebase config environment variables.";
  }
  if (combined.includes("auth/configuration-not-found")) {
    return "Firebase Authentication configuration was not found for this project. Confirm Google Sign-In is enabled in Firebase Console.";
  }
  if (combined.includes("auth/network-request-failed")) {
    return "Network error while contacting Firebase Auth. Check your connection and try again.";
  }
  return code
    ? `Could not sign in with Google (${code}). Please try again.`
    : `Could not sign in with Google right now (${msg}). Please try again.`;
}

export function FirebaseProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [configured, setConfigured] = useState(isFirebaseConfigured);
  const [authError, setAuthError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let unsubscribe: (() => void) | undefined;

    void ensureFirebaseInitialized().then((ready) => {
      if (!active) return;
      setConfigured(ready);
      if (!ready) {
        setAuthReady(true);
        return;
      }
      unsubscribe = onAuthStateChanged(auth, (nextUser) => {
        setUser(nextUser);
        setAuthReady(true);
      });
    });

    return () => {
      active = false;
      if (unsubscribe) unsubscribe();
    };
  }, []);

  const signInWithGoogle = useCallback(async () => {
    setAuthError(null);
    const ready = await ensureFirebaseInitialized();
    setConfigured(ready);
    if (!ready) {
      setAuthError(
        "Firebase Sign-In is not configured on the backend yet. Please reload in a moment or verify Cloud Run env vars."
      );
      return;
    }
    setIsSigningIn(true);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (error) {
      const formatted = formatAuthError(error);
      if (formatted) {
        setAuthError(formatted);
      }
    } finally {
      setIsSigningIn(false);
    }
  }, []);

  const signOutUser = useCallback(async () => {
    setAuthError(null);
    try {
      await signOut(auth);
    } catch {
      setAuthError("Could not sign out right now. Please try again.");
    }
  }, []);

  const clearAuthError = useCallback(() => setAuthError(null), []);

  const value = useMemo<FirebaseContextValue>(
    () => ({
      user,
      authReady,
      isSigningIn,
      isFirebaseConfigured: configured,
      authError,
      signInWithGoogle,
      signOutUser,
      clearAuthError,
    }),
    [user, authReady, isSigningIn, configured, authError, signInWithGoogle, signOutUser, clearAuthError]
  );

  return <FirebaseContext.Provider value={value}>{children}</FirebaseContext.Provider>;
}

export function useFirebaseAuth(): FirebaseContextValue {
  const ctx = useContext(FirebaseContext);
  if (!ctx) {
    throw new Error("useFirebaseAuth must be used inside a FirebaseProvider");
  }
  return ctx;
}
