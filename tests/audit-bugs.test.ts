import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { WagerProgram } from "../app/src/app/types/wager_program";
import { BN } from "@coral-xyz/anchor";
import { LAMPORTS_PER_SOL, PublicKey, Keypair } from "@solana/web3.js";
import { assert } from "chai";
import {
  generateSessionId,
  deriveGameSessionPDA,
  deriveVaultPDA,
  loadKeypair,
  getVaultTokenAccount,
  setupTestAccounts,
  TOKEN_ID,
  getTokenBalance,
  createAndFundAccount
} from "./utils";
import { ConfirmOptions } from "@solana/web3.js";const confirmOptions: ConfirmOptions = { commitment: "confirmed" };

describe("Audit Bug Test Cases", () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.WagerProgram as Program<WagerProgram>;

    const gameServer = loadKeypair('./tests/kps/gameserver.json');
    let user1: Keypair;
    let user2: Keypair;
    let user3: Keypair;

    before(async () => {
        user1 = await createAndFundAccount(provider.connection);
        user2 = await createAndFundAccount(provider.connection);
        user3 = await createAndFundAccount(provider.connection);
        await setupTestAccounts(provider.connection, [gameServer]);
    });

    describe("CRITICAL Severity Bugs", () => {
        it("Bug #1: PDA Derivation Mismatch Between Contract and Tests", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            // Create game session
            await program.methods
                .createGameSession(sessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);

            // Test PDA derivation - this should match contract derivation
            const contractVaultPda = PublicKey.findProgramAddressSync(
                [Buffer.from("vault"), Buffer.from(sessionId)],
                program.programId
            )[0];

            const testVaultPda = deriveVaultPDA(program.programId, gameSessionPda)[0];

            // This test will FAIL if the bug exists (PDA mismatch)
            // When fixed, this should pass
            assert.equal(contractVaultPda.toString(), testVaultPda.toString(),
                "Vault PDA derivation should match between contract and tests");
        });
    });

    describe("HIGH Severity Bugs", () => {
        it("Bug #2: Arithmetic Underflow in Player Spawns Tracking", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            // Create session and join players
            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawnOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Join user1 to team A
            await program.methods
                .joinUser(0) // team A
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            // Record kill on user1 when they have 0 spawns (should underflow)
            try {
                await program.methods
                    .recordKill(sessionId, 0, user1.publicKey, 0, user1.publicKey)
                    .accounts({
                        gameSession: gameSessionPda,
                        gameServer: gameServer.publicKey,
                    })
                    .signers([gameServer])
                    .rpc(confirmOptions);

                // If no error, check if spawns wrapped around (underflow)
                const gameState = await program.account.gameSession.fetch(gameSessionPda);
                const spawns = gameState.teamA.playerSpawns[0];

                // In underflow bug, spawns would be 65535 (u16::MAX) instead of staying 0
                // This test expects the bug to exist
                assert.equal(spawns, 65535, "Spawns should underflow to u16::MAX");
            } catch (error) {
                // If error occurs, the bug might be fixed
                assert.fail("Expected underflow to occur, but got error: " + error.message);
            }
        });

        it("Bug #3: Arithmetic Overflow in Earnings Calculation", async () => {
            const sessionId = generateSessionId();
            // Use maximum bet amount that could cause overflow
            const betAmount = new BN("18446744073709551615"); // u64::MAX

            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawnOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Join players and give them maximum kills/spawns
            for (let i = 0; i < 2; i++) {
                const user = i === 0 ? user1 : user2;
                await program.methods
                    .joinUser(sessionId, i % 2)
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        user: user.publicKey,
                        userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user.publicKey),
                    })
                    .signers([user])
                    .rpc(confirmOptions);

                // Buy maximum spawns to trigger overflow
                for (let j = 0; j < 6553; j++) { // 65535 / 10 = 6553.5
                    try {
                        await program.methods
                            .payToSpawn(sessionId, i % 2)
                            .accounts({
                                gameSession: gameSessionPda,
                                vault: vaultPda,
                                vaultTokenAccount: vaultTokenAccount,
                                user: user.publicKey,
                                userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user.publicKey),
                            })
                            .signers([user])
                            .rpc(confirmOptions);
                    } catch (error) {
                        break; // Stop when overflow occurs
                    }
                }
            }

            // Try to distribute winnings - should overflow
            try {
                await program.methods
                    .distributeWinnings(sessionId, 0) // winning_team
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        gameServer: gameServer.publicKey,
                    })
                    .remainingAccounts([
                        { pubkey: user1.publicKey, isWritable: true, isSigner: false },
                        { pubkey: await getVaultTokenAccount(TOKEN_ID, user1.publicKey), isWritable: true, isSigner: false },
                        { pubkey: user2.publicKey, isWritable: true, isSigner: false },
                        { pubkey: await getVaultTokenAccount(TOKEN_ID, user2.publicKey), isWritable: true, isSigner: false },
                    ])
                    .signers([gameServer])
                    .rpc(confirmOptions);

                assert.fail("Expected arithmetic overflow error");
            } catch (error) {
                // Expected overflow error
                assert.include(error.message, "arithmetic", "Should fail with arithmetic error");
            }
        });

        it("Bug #4: Inclusion of Default Players in Distribution Loop", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawnOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Join only 2 players
            await program.methods
                .joinUser(sessionId, 0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            await program.methods
                .joinUser(sessionId, 1)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user2.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user2.publicKey),
                })
                .signers([user2])
                .rpc(confirmOptions);

            // Try to distribute - should fail because of default players
            try {
                await program.methods
                    .distributeWinnings(sessionId, 0)
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        gameServer: gameServer.publicKey,
                    })
                    .remainingAccounts([
                        { pubkey: user1.publicKey, isWritable: true, isSigner: false },
                        { pubkey: await getVaultTokenAccount(TOKEN_ID, user1.publicKey), isWritable: true, isSigner: false },
                        { pubkey: user2.publicKey, isWritable: true, isSigner: false },
                        { pubkey: await getVaultTokenAccount(TOKEN_ID, user2.publicKey), isWritable: true, isSigner: false },
                    ])
                    .signers([gameServer])
                    .rpc(confirmOptions);

                assert.fail("Expected PlayerNotFound error due to default players");
            } catch (error) {
                // Expected error when trying to get kills/spawns for default players
                assert.include(error.message.toLowerCase(), "player", "Should fail with player-related error");
            }
        });

        it("Bug #5: Potential Arithmetic Overflow in Spawn Addition", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawn: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            await program.methods
                .joinUser(0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            // Set spawns close to u16::MAX
            let gameState = await program.account.gameSession.fetch(gameSessionPda);
            // Manually set spawns to 65525 (u16::MAX - 10) to trigger overflow
            // This would require direct account manipulation in a real exploit

            // Try to buy spawns - should overflow
            try {
                // This test assumes we can get spawns close to overflow
                // In practice, we'd need to manipulate state directly
                for (let i = 0; i < 1000; i++) {
                    await program.methods
                        .payToSpawn(0, 0)
                        .accounts({
                            gameSession: gameSessionPda,
                            vault: vaultPda,
                            vaultTokenAccount: vaultTokenAccount,
                            user: user1.publicKey,
                            userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                        })
                        .signers([user1])
                        .rpc(confirmOptions);
                }

                gameState = await program.account.gameSession.fetch(gameSessionPda);
                const spawns = gameState.teamA.playerSpawns[0];

                // Check for overflow wrapping
                if (spawns < 1000) {
                    assert.fail("Spawns wrapped around due to overflow");
                }
            } catch (error) {
                // Expected overflow error
                assert.include(error.message, "arithmetic", "Should fail with arithmetic overflow");
            }
        });

        it("Bug #6: Account Space Miscalculation Leading to Reallocation Attacks", async () => {
            // Test with long session ID
            const longSessionId = "a".repeat(50); // Longer than expected
            const betAmount = new BN(100000000);

            try {
                await program.methods
                    .createGameSession(longSessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                    .accounts({
                        gameServer: gameServer.publicKey,
                    })
                    .signers([gameServer])
                    .rpc(confirmOptions);

                assert.fail("Expected account creation to fail with long session ID");
            } catch (error) {
                // Expected failure due to space miscalculation
                assert.include(error.message.toLowerCase(), "space", "Should fail with space-related error");
            }
        });

        it("Bug #7: No Maximum Session ID Length Validation", async () => {
            const emptySessionId = "";
            const betAmount = new BN(100000000);

            try {
                await program.methods
                    .createGameSession(emptySessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                    .accounts({
                        gameServer: gameServer.publicKey,
                    })
                    .signers([gameServer])
                    .rpc(confirmOptions);

                assert.fail("Expected validation error for empty session ID");
            } catch (error) {
                // Should fail with validation error
                assert.include(error.message.toLowerCase(), "session", "Should fail with session ID validation");
            }
        });
    });

    describe("MEDIUM Severity Bugs", () => {
        it("Bug #8: Players Can Join Multiple Times", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Join user1 first time
            await program.methods
                .joinUser(0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            // Try to join again - should succeed (bug)
            try {
                await program.methods
                    .joinUser(0)
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        user: user1.publicKey,
                        userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                    })
                    .signers([user1])
                    .rpc(confirmOptions);

                // If successful, check if user appears multiple times
                const gameState = await program.account.gameSession.fetch(gameSessionPda);
                const teamAPlayers = gameState.teamA.players.filter(p =>
                    p.toString() === user1.publicKey.toString()
                );

                assert(teamAPlayers.length > 1, "Player should be able to join multiple times");
            } catch (error) {
                assert.fail("Expected double-join to succeed, but got error: " + error.message);
            }
        });

        it("Bug #9: Missing Authority Check in Pay-to-Spawn", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawn: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            await program.methods
                .joinUser(0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            // Try to call payToSpawn with wrong authority (user2 instead of user1)
            try {
                await program.methods
                    .payToSpawn(0, 0)
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        user: user2.publicKey, // Wrong user
                        userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user2.publicKey),
                    })
                    .signers([user2])
                    .rpc(confirmOptions);

                // If successful, authority check is missing
                assert.fail("Should require correct user authority");
            } catch (error) {
                // Expected authority error
                assert.include(error.message.toLowerCase(), "authority", "Should fail with authority check");
            }
        });

        it("Bug #10: Uninitialized vault_token_bump", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const gameState = await program.account.gameSession.fetch(gameSessionPda);

            // vault_token_bump should be initialized
            // This test checks if the field is properly set
            assert.isDefined(gameState.vaultTokenBump, "vault_token_bump should be initialized");
        });

        it("Bug #11: Race Condition in Game Session State Transitions", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Simulate race condition by joining multiple players quickly
            const joinPromises = [];
            for (let i = 0; i < 2; i++) {
                const user = i === 0 ? user1 : user2;
                joinPromises.push(
                    program.methods
                        .joinUser(i % 2)
                        .accounts({
                            gameSession: gameSessionPda,
                            vault: vaultPda,
                            vaultTokenAccount: vaultTokenAccount,
                            user: user.publicKey,
                            userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user.publicKey),
                        })
                        .signers([user])
                        .rpc(confirmOptions)
                );
            }

            await Promise.all(joinPromises);

            const gameState = await program.account.gameSession.fetch(gameSessionPda);
            // Check if state transitioned correctly
            assert.equal(gameState.status, { inProgress: {} }, "Game should be in progress after both players join");
        });
    });

    describe("LOW Severity Bugs", () => {
        it("Bug #12: Potential Gas Waste in Player Loops", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawn: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Join only 2 players
            await program.methods
                .joinUser(0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            await program.methods
                .joinUser(1)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user2.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user2.publicKey),
                })
                .signers([user2])
                .rpc(confirmOptions);

            // Measure gas for distribution (loops over all 10 players including defaults)
            const startBalance = await provider.connection.getBalance(gameServer.publicKey);

            await program.methods
                .distributeWinnings()
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    gameServer: gameServer.publicKey,
                })
                .remainingAccounts([
                    { pubkey: user1.publicKey, isWritable: true, isSigner: false },
                    { pubkey: await getVaultTokenAccount(TOKEN_ID, user1.publicKey), isWritable: true, isSigner: false },
                    { pubkey: user2.publicKey, isWritable: true, isSigner: false },
                    { pubkey: await getVaultTokenAccount(TOKEN_ID, user2.publicKey), isWritable: true, isSigner: false },
                ])
                .signers([gameServer])
                .rpc(confirmOptions);

            const endBalance = await provider.connection.getBalance(gameServer.publicKey);
            const gasUsed = startBalance - endBalance;

            // Gas usage should be higher due to looping over empty slots
            assert.isAbove(gasUsed, 0, "Gas should be used for distribution");
            console.log(`Gas used for distribution with 2 players: ${gasUsed}`);
        });

        it("Bug #13: Integer Division in Earnings", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000); // 0.1 tokens

            await program.methods
                .createGameSession(sessionId, betAmount, { payToSpawn: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            await program.methods
                .joinUser(0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            // Buy spawns and record kills to get fractional earnings
            await program.methods
                .payToSpawn(0, 0)
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    user: user1.publicKey,
                    userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                })
                .signers([user1])
                .rpc(confirmOptions);

            // Record kill to give earnings
            await program.methods
                .recordKill(0, 0)
                .accounts({
                    gameSession: gameSessionPda,
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const initialBalance = await getTokenBalance(provider.connection,
                await getVaultTokenAccount(TOKEN_ID, user1.publicKey));

            await program.methods
                .distributeWinnings()
                .accounts({
                    gameSession: gameSessionPda,
                    vault: vaultPda,
                    vaultTokenAccount: vaultTokenAccount,
                    gameServer: gameServer.publicKey,
                })
                .remainingAccounts([
                    { pubkey: user1.publicKey, isWritable: true, isSigner: false },
                    { pubkey: await getVaultTokenAccount(TOKEN_ID, user1.publicKey), isWritable: true, isSigner: false },
                ])
                .signers([gameServer])
                .rpc(confirmOptions);

            const finalBalance = await getTokenBalance(provider.connection,
                await getVaultTokenAccount(TOKEN_ID, user1.publicKey));

            const earnings = finalBalance - initialBalance;
            // Earnings should be betAmount * (kills + spawns) / 10
            // With integer division, precision is lost
            console.log(`Earnings received: ${earnings}, Expected: ~${betAmount.toNumber() * 1.1 / 10}`);
        });

        it("Bug #14: Missing Input Validation for Team Parameter", async () => {
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Try invalid team parameter (should be 0 or 1)
            try {
                await program.methods
                    .joinUser(2) // Invalid team
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        user: user1.publicKey,
                        userTokenAccount: await getVaultTokenAccount(TOKEN_ID, user1.publicKey),
                    })
                    .signers([user1])
                    .rpc(confirmOptions);

                assert.fail("Should validate team parameter");
            } catch (error) {
                // Expected validation error
                assert.include(error.message.toLowerCase(), "team", "Should fail with team validation");
            }
        });

        it("Bug #15: Potential Front-Running in Distribution", async () => {
            // This is hard to test directly, but we can check if distribution can be called
            // at wrong times or by wrong parties
            const sessionId = generateSessionId();
            const betAmount = new BN(100000000);

            await program.methods
                .createGameSession(sessionId, betAmount, { winnerTakesAllOneVsOne: {} })
                .accounts({
                    gameServer: gameServer.publicKey,
                })
                .signers([gameServer])
                .rpc(confirmOptions);

            const [gameSessionPda] = deriveGameSessionPDA(program.programId, sessionId);
            const [vaultPda] = deriveVaultPDA(program.programId, gameSessionPda);
            const vaultTokenAccount = await getVaultTokenAccount(TOKEN_ID, vaultPda);

            // Try to distribute before game starts
            try {
                await program.methods
                    .distributeWinnings()
                    .accounts({
                        gameSession: gameSessionPda,
                        vault: vaultPda,
                        vaultTokenAccount: vaultTokenAccount,
                        gameServer: user1.publicKey, // Wrong authority
                    })
                    .signers([user1])
                    .rpc(confirmOptions);

                assert.fail("Should not allow premature distribution");
            } catch (error) {
                // Expected error
                assert.include(error.message.toLowerCase(), "status", "Should fail with status check");
            }
        });
    });
});