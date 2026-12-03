// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

contract MockTarget {
    uint256 public calls;
    uint256 public totalReceived;
    function ping() external payable { calls++; totalReceived += msg.value; }
    function pong() external payable { calls += 10; totalReceived += msg.value; }
    receive() external payable { totalReceived += msg.value; }
}
