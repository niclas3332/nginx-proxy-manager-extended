// The instance context on its own (no imports of the fleet hooks), so useMe can read it and the fleet hooks can read
// useMe without an import cycle. instance.tsx re-exports it.
import { createContext, useContext } from "react";

/** null = this instance, else the ID of another fleet instance. */
export type InstanceRef = string | null;

export const InstanceContext = createContext<InstanceRef>(null);

/** The instance of the surrounding InstanceProvider; null (this instance) outside of one. */
export function useInstance(): InstanceRef {
  return useContext(InstanceContext);
}
