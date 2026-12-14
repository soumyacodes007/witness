// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity >=0.7.0 <0.9.0;

// Pull the real Safe v1.4.1 contracts into the build so their artifacts land in out/.
import {SafeL2} from "safe/SafeL2.sol";
import {SafeProxyFactory} from "safe/proxies/SafeProxyFactory.sol";
import {MultiSendCallOnly} from "safe/libraries/MultiSendCallOnly.sol";
