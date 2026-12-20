/**
 * Backwards-compatible aliases forwarding legacy FIR1 helpers to canonical FRC-20 (`FIP-4` selectors).
 * @deprecated Prefer importing `encodeFrc20*`, `frc20BalanceStorageKeyHex`, and `encodeTestnetFaucetDrip` from `frc20.js`.
 */
export {
  decodeU128Le,
  encodeFrc20Allowance as encodeFir1Allowance,
  encodeFrc20Approve as encodeFir1Approve,
  encodeFrc20BalanceOf as encodeFir1BalanceOf,
  encodeFrc20Transfer as encodeFir1Transfer,
  encodeFrc20TransferFrom as encodeFir1TransferFrom,
  encodeTestnetFaucetDrip as encodeFir1FaucetDrip,
  frc20BalanceStorageKeyHex as fir1BalanceStorageKeyHex,
} from "./frc20.js";
