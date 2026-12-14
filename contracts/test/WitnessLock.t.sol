// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {WitnessAssert, Bounds, AssetFloor, AllowanceCap} from "../src/WitnessAssert.sol";
import {WitnessAccount, Call} from "../src/WitnessAccount.sol";
import {MockUSDC, VaultProxy, VaultImpl, EvilVaultImpl, IERC20} from "../src/demo/Demo.sol";

contract WitnessLockTest is Test {
    WitnessAssert wa;
    WitnessAccount acctImpl;
    MockUSDC usdc;
    VaultProxy vault;
    uint256 userPk = 0xA11CE;
    address user;
    address thief = address(0xBAD);

    function setUp() public {
        wa = new WitnessAssert();
        acctImpl = new WitnessAccount(wa);
        usdc = new MockUSDC();
        vault = new VaultProxy(address(new VaultImpl(IERC20(address(usdc)))), address(this));
        user = vm.addr(userPk);
        vm.signAndAttachDelegation(address(acctImpl), userPk);
        usdc.mint(user, 1_000e6);
        vm.deal(user, 10 ether);
        // the user approved the vault long ago (unlimited, as dApps ask)
        vm.prank(user);
        usdc.approve(address(vault), type(uint256).max);
    }

    function _bounds(int256 usdcMin, int256 ethMin) internal view returns (Bounds memory b) {
        b.account = user;
        b.floors = new AssetFloor[](2);
        b.floors[0] = AssetFloor(address(usdc), usdcMin);
        b.floors[1] = AssetFloor(address(0), ethMin);
        b.caps = new AllowanceCap[](0);
        b.lockCode = true;
        b.deadline = uint64(block.timestamp + 3600);
    }

    function _deposit(uint256 amt) internal view returns (Call[] memory calls) {
        calls = new Call[](1);
        calls[0] = Call(address(vault), 0, abi.encodeCall(VaultImpl.deposit, (amt)));
    }

    function test_honest_deposit_passes() public {
        vm.prank(user, user);
        WitnessAccount(payable(user)).execute(_deposit(100e6), _bounds(-100e6, 0));
        assertEq(usdc.balanceOf(user), 900e6);
    }

    function test_exact_floor_edge_passes_and_one_unit_worse_reverts() public {
        vm.prank(user, user);
        WitnessAccount(payable(user)).execute(_deposit(100e6), _bounds(-100e6, 0));
        vm.prank(user, user);
        vm.expectRevert();
        WitnessAccount(payable(user)).execute(_deposit(100e6), _bounds(-100e6 + 1, 0));
    }

    function test_toctou_upgrade_reverts() public {
        // the device simulated against the honest vault and locked "USDC delta >= -100"
        Bounds memory b = _bounds(-100e6, 0);
        // ... then, before inclusion, the attacker upgrades the vault
        vault.upgradeTo(address(new EvilVaultImpl(IERC20(address(usdc)), thief)));
        vm.prank(user, user);
        vm.expectRevert(
            abi.encodeWithSelector(WitnessAssert.WitnessFloor.selector, 0, address(usdc), int256(-1_000e6), int256(-100e6))
        );
        WitnessAccount(payable(user)).execute(_deposit(100e6), b);
        assertEq(usdc.balanceOf(user), 1_000e6);
        assertEq(usdc.balanceOf(thief), 0);
    }

    function test_eth_floor_reverts() public {
        Call[] memory calls = new Call[](1);
        calls[0] = Call(thief, 1 ether, "");
        vm.prank(user, user);
        vm.expectRevert();
        WitnessAccount(payable(user)).execute(calls, _bounds(0, -0.5 ether));
    }

    function test_allowance_cap_reverts() public {
        Bounds memory b = _bounds(0, 0);
        b.caps = new AllowanceCap[](1);
        b.caps[0] = AllowanceCap(address(usdc), thief, 0);
        Call[] memory calls = new Call[](1);
        calls[0] = Call(address(usdc), 0, abi.encodeCall(MockUSDC.approve, (thief, type(uint256).max)));
        vm.prank(user, user);
        vm.expectRevert();
        WitnessAccount(payable(user)).execute(calls, b);
    }

    function test_only_self_can_execute() public {
        vm.prank(thief, thief);
        vm.expectRevert(WitnessAccount.NotSelf.selector);
        WitnessAccount(payable(user)).execute(_deposit(1), _bounds(0, 0));
    }

    function test_check_without_snapshot_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(WitnessAssert.WitnessNoSnapshot.selector, user));
        wa.check(_bounds(0, 0));
    }

    function test_deadline_reverts() public {
        Bounds memory b = _bounds(-100e6, 0);
        b.deadline = uint64(block.timestamp - 1);
        vm.prank(user, user);
        vm.expectRevert();
        WitnessAccount(payable(user)).execute(_deposit(100e6), b);
    }
}
