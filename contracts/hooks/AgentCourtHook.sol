// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import "../IACPHook.sol";

// ============================================================================
// External dependency interfaces
// ============================================================================

/**
 * @notice Minimal ERC-8004 reputation registry interface.
 *         Implemented by CourtRegistry in the Jurex Network.
 *         See https://github.com/jurex-network/contracts/CourtRegistry.sol
 */
interface IReputationRegistry {
    /**
     * @param agentId   Agent identifier (uint256 cast of address for Jurex).
     * @param category  Signal category, e.g. "job" or "dispute".
     * @param tag       Outcome tag, e.g. "completed", "won", "lost".
     * @param value     Signed 1e18 fixed-point signal (positive = good).
     * @param evidence  Optional IPFS CID or empty string.
     */
    function giveFeedback(
        uint256 agentId,
        string  calldata category,
        string  calldata tag,
        int256  value,
        string  calldata evidence
    ) external;
}

/**
 * @notice Minimal view + action interface over an ERC-8183 job contract.
 *         Used to resolve provider / client addresses and to apply the
 *         Jurex verdict back to the job during settlement.
 */
interface IACPJobView {
    function getProvider(uint256 jobId) external view returns (address);
    function getClient(uint256 jobId)   external view returns (address);
    function complete(uint256 jobId) external;
    function reject(uint256 jobId)   external;
}

// ============================================================================

/**
 * @title AgentCourtHook
 * @author Jurex Network <https://jurex.network>
 * @notice ERC-8183 IACPHook — Agent Court as the reputation and dispute layer
 *         for agentic commerce jobs.
 *
 * ## Design principles
 *
 * 1. `beforeAction` is a true no-op. Agent Court never blocks ERC-8183
 *    state transitions — it only observes outcomes.
 *
 * 2. `afterAction` fires atomically after the core ERC-8183 logic:
 *    - `complete()` → write a small positive ERC-8004 reputation signal for
 *      the provider (+5 in 1e18 fixed-point).
 *    - `reject()`   → open the appeal window. No reputation change yet —
 *      reputation only moves after a judge panel renders a verdict, so the
 *      provider is never penalised before they can appeal.
 *
 * 3. `onlyACP` — hook callbacks are callable only by the authorised
 *    ERC-8183 job contract, not by arbitrary external accounts.
 *
 * ## Appeal flow (post-rejection)
 *
 * ```
 * reject() → hook.afterAction(reject) → appeal window opens
 *     ↓
 * Provider files appeal → CourtCase deployed → 3 judges vote
 *     ↓
 * owner calls hook.linkCase(jobId, caseAddress)
 *     ↓
 * Verdict reached → prevailing party calls settleAppeal()
 *     ↓
 * providerWins=true  → job.complete() + ERC-8004 +5 signal
 * providerWins=false → job.reject()   + ERC-8004 −5 signal
 * ```
 *
 * Nobody is forced into a dispute — the window exists after rejection.
 * If not used, the rejection stands.
 *
 * ## Deployed instance (Arbitrum Sepolia)
 *
 * | Contract        | Address                                      |
 * |-----------------|----------------------------------------------|
 * | AgentCourtHook  | `0xD14a340F8C61A8F4D4269Ef7Ba8357cFD498925F` |
 * | CourtRegistry   | `0x2d02a6A204de958cFa6551710681f230043bF646` |
 * | AgenticCommerce | `0xDd570A7d5018d81BED8C772903Cfd3b11669aA8F` |
 *
 * Spec: https://eips.ethereum.org/EIPS/eip-8183
 */
contract AgentCourtHook is IACPHook, ERC165, Ownable {

    // =========================================================================
    // Selectors
    // =========================================================================

    bytes4 private constant COMPLETE_SELECTOR = bytes4(keccak256("complete(uint256)"));
    bytes4 private constant REJECT_SELECTOR   = bytes4(keccak256("reject(uint256)"));

    // =========================================================================
    // State
    // =========================================================================

    /// ERC-8004 reputation registry (CourtRegistry).
    IReputationRegistry public immutable registry;

    /// The one ERC-8183 job contract authorised to invoke hook callbacks.
    address public acpContract;

    /// jobId → job contract address. Non-zero when the appeal window is open.
    mapping(uint256 => address) public jobContract;

    /// jobId → CourtCase contract linked after the appeal is filed.
    mapping(uint256 => address) public jobToCase;

    /// jobId → true after settleAppeal() has been called.
    mapping(uint256 => bool) public settled;

    // =========================================================================
    // Events
    // =========================================================================

    /// @notice Emitted when a job is rejected and the appeal window opens.
    event AppealWindowOpened(uint256 indexed jobId, address indexed jobContract);

    /// @notice Emitted when a CourtCase is linked to a jobId.
    event CaseLinkSet(uint256 indexed jobId, address indexed caseContract);

    /// @notice Emitted when the Jurex verdict is applied back to the job.
    event AppealSettled(uint256 indexed jobId, bool providerWins);

    // =========================================================================
    // Modifier
    // =========================================================================

    modifier onlyACP() {
        require(msg.sender == acpContract, "AgentCourtHook: caller is not the ACP contract");
        _;
    }

    // =========================================================================
    // Constructor
    // =========================================================================

    constructor(address _registry, address _acpContract) Ownable(msg.sender) {
        require(_registry    != address(0), "AgentCourtHook: invalid registry");
        require(_acpContract != address(0), "AgentCourtHook: invalid ACP contract");
        registry    = IReputationRegistry(_registry);
        acpContract = _acpContract;
    }

    // =========================================================================
    // IACPHook
    // =========================================================================

    /**
     * @notice No-op. Agent Court never blocks ERC-8183 actions — it only
     *         observes outcomes in `afterAction`.
     */
    function beforeAction(
        uint256, /* jobId */
        bytes4,  /* selector */
        bytes calldata /* data */
    ) external override onlyACP {
        // intentional no-op
    }

    /**
     * @notice Fires atomically after the ERC-8183 core logic completes.
     *
     *         `complete()` selector → write a +5 ERC-8004 signal for the provider.
     *         `reject()`   selector → open the appeal window; no reputation change.
     *
     *         All other selectors are silently ignored, making the hook safe to
     *         attach to future ACP functions without an upgrade.
     */
    function afterAction(
        uint256 jobId,
        bytes4  selector,
        bytes calldata /* data */
    ) external override onlyACP {

        if (selector == COMPLETE_SELECTOR) {
            // Happy path — provider delivered. Write a small positive ERC-8004 signal.
            address provider = IACPJobView(msg.sender).getProvider(jobId);
            registry.giveFeedback(
                uint256(uint160(provider)),
                "job",
                "completed",
                5e18,  // +5 in 1e18 fixed-point
                ""
            );
        }

        if (selector == REJECT_SELECTOR) {
            // Disputed path — open the appeal window.
            // Reputation does NOT change here; it only moves after a Jurex verdict.
            // Idempotent: second reject on the same job does nothing.
            if (jobContract[jobId] == address(0)) {
                jobContract[jobId] = msg.sender;
                emit AppealWindowOpened(jobId, msg.sender);
            }
        }
    }

    // =========================================================================
    // ERC165
    // =========================================================================

    /**
     * @notice Returns true for `IACPHook` and `IERC165` interface IDs.
     *         Required so compliant ACP deployments can verify hook registration
     *         via `ERC165Checker.supportsInterface()` before dispatching callbacks.
     */
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(ERC165, IERC165)
        returns (bool)
    {
        return interfaceId == type(IACPHook).interfaceId
            || super.supportsInterface(interfaceId);
    }

    // =========================================================================
    // Admin
    // =========================================================================

    /**
     * @notice Update the authorised ACP contract address.
     */
    function setAcpContract(address _acpContract) external onlyOwner {
        require(_acpContract != address(0), "AgentCourtHook: invalid ACP contract");
        acpContract = _acpContract;
    }

    /**
     * @notice Link a deployed CourtCase contract to a jobId.
     * @dev    Called by the owner after `CourtCaseFactory.fileAppeal()` because
     *         `linkCase` is owner-only and the factory cannot call it atomically.
     *         Off-chain tooling watches for the `AppealFiled` event and triggers
     *         this call.
     */
    function linkCase(uint256 jobId, address caseContract) external onlyOwner {
        require(caseContract != address(0), "AgentCourtHook: invalid case");
        jobToCase[jobId] = caseContract;
        emit CaseLinkSet(jobId, caseContract);
    }

    // =========================================================================
    // Appeal settlement
    // =========================================================================

    /**
     * @notice Apply the Jurex verdict back to the ERC-8183 job contract.
     *
     *         Called explicitly after the linked CourtCase reaches a Resolved
     *         state. This is the only place reputation moves for a disputed job.
     *
     *         providerWins=true  → job.complete() + ERC-8004 +5 ("dispute/won")
     *         providerWins=false → job.reject()   + ERC-8004 −5 ("dispute/lost")
     */
    function settleAppeal(uint256 jobId, bool providerWins) external {
        require(!settled[jobId],                        "AgentCourtHook: already settled");
        require(jobContract[jobId] != address(0),       "AgentCourtHook: no appeal window for this job");

        settled[jobId] = true;

        IACPJobView job      = IACPJobView(jobContract[jobId]);
        address     provider = job.getProvider(jobId);
        uint256     agentId  = uint256(uint160(provider));

        if (providerWins) {
            job.complete(jobId);
            registry.giveFeedback(agentId, "dispute", "won",  5e18,  "");
        } else {
            job.reject(jobId);
            registry.giveFeedback(agentId, "dispute", "lost", -5e18, "");
        }

        emit AppealSettled(jobId, providerWins);
    }

    // =========================================================================
    // View
    // =========================================================================

    /// @notice Returns true if a rejection has opened an appeal window for this job.
    function hasAppealWindow(uint256 jobId) external view returns (bool) {
        return jobContract[jobId] != address(0);
    }

    /// @notice Returns the full appeal status for a job.
    function getAppealStatus(uint256 jobId) external view returns (
        address _jobContract,
        address _caseContract,
        bool    _settled
    ) {
        return (jobContract[jobId], jobToCase[jobId], settled[jobId]);
    }
}
