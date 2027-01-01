/**
 * Precompiled `FIP-114` Level 2 KoalaBear FRI STARK circuit descriptors (`*.circuits.json`)
 * emitted by `forc` for the five canonical Fortitude v0.5.3 private contract standards:
 *   - `FRC-34`   (5 circuits: `shieldedMint`, `shieldedTransfer`, `shieldedBurn`, `shieldedMapCreate`, `shieldedMapUpdate`)
 *   - `FRC-734`  (3 circuits: `shieldedMintNFT`, `shieldedTransferNFT`, `shieldedBurnNFT`)
 *   - `FRC-3455` (4 circuits: `shieldedMintClass`, `shieldedTransferSingle`, `shieldedTransferBatch2`, `shieldedBurnClass`)
 *   - `FRC-2634` (2 circuits: `shieldedPermit`, `shieldedConsumePermit`)
 *   - `FRC-4634` (5 circuits: `shieldedDeposit`, `shieldedTransferShares`, `shieldedRedeem`, `shieldedClaimRedemption`, `shieldedAccrueYield`)
 *
 * Bundled directly in `libfortitude` so external integrators can prove and verify all standard
 * private FRC interactions in Node.js or browsers without building `forc` from source.
 */

import type { CompiledForlicaCircuitJson } from "./private-frc.js";
import frc34Json from "./circuits/FRC34.circuits.json" with { type: "json" };
import frc734Json from "./circuits/FRC734.circuits.json" with { type: "json" };
import frc3455Json from "./circuits/FRC3455.circuits.json" with { type: "json" };
import frc2634Json from "./circuits/FRC2634.circuits.json" with { type: "json" };
import frc2634ScopedPermitJson from "./circuits/FRC2634ScopedPermit.circuits.json" with { type: "json" };
import frc4634Json from "./circuits/FRC4634.circuits.json" with { type: "json" };

export const FRC34_CIRCUITS: readonly CompiledForlicaCircuitJson[] =
  frc34Json as unknown as readonly CompiledForlicaCircuitJson[];

export const FRC734_CIRCUITS: readonly CompiledForlicaCircuitJson[] =
  frc734Json as unknown as readonly CompiledForlicaCircuitJson[];

export const FRC3455_CIRCUITS: readonly CompiledForlicaCircuitJson[] =
  frc3455Json as unknown as readonly CompiledForlicaCircuitJson[];

export const FRC2634_CIRCUITS: readonly CompiledForlicaCircuitJson[] =
  frc2634Json as unknown as readonly CompiledForlicaCircuitJson[];

/** Bundled `IFRC2634ScopedPermit` (`consumeScopedPermitAndCall`, `0xc6d5e2bd`) circuit manifest (`FRC-001`, `PRIVACY-002`). */
export const FRC2634_SCOPED_PERMIT_CIRCUITS: readonly CompiledForlicaCircuitJson[] =
  frc2634ScopedPermitJson as unknown as readonly CompiledForlicaCircuitJson[];

export const FRC4634_CIRCUITS: readonly CompiledForlicaCircuitJson[] =
  frc4634Json as unknown as readonly CompiledForlicaCircuitJson[];

export const STANDARD_FRC_CIRCUITS = {
  FRC34: FRC34_CIRCUITS,
  FRC734: FRC734_CIRCUITS,
  FRC3455: FRC3455_CIRCUITS,
  FRC2634: FRC2634_CIRCUITS,
  FRC2634ScopedPermit: FRC2634_SCOPED_PERMIT_CIRCUITS,
  FRC4634: FRC4634_CIRCUITS,
} as const;

export type StandardFrcName = keyof typeof STANDARD_FRC_CIRCUITS;

/**
 * Looks up a bundled `FIP-114` Level 2 circuit descriptor by standard name and Forlica function name
 * (e.g. `getStandardFrcCircuit("FRC34", "shieldedTransfer")`).
 */
export function getStandardFrcCircuit(
  standard: StandardFrcName,
  functionName: string
): CompiledForlicaCircuitJson {
  const list = STANDARD_FRC_CIRCUITS[standard];
  if (!list) {
    throw new Error(`Unknown standard FRC contract: ${String(standard)}`);
  }
  const found = list.find((c) => c.function_name === functionName);
  if (!found) {
    const names = list.map((c) => c.function_name).join(", ");
    throw new Error(`Unknown circuit '${functionName}' on ${standard} (available: ${names})`);
  }
  return found;
}
