--!strict
--[[
	Example: a realistic server-side security bootstrap using Aegis.

	Drop a copy of this in ServerScriptService and point the `require` at wherever
	Aegis lives for you (Packages, ServerStorage, ...). The Economy/Shop/Rewards
	tables here are stubs so the file is self-contained and compiles; replace them
	with your real services. The POINT is the shape: validate + rate-limit at the
	boundary, authorize + re-derive inside, keep every amount server-side.

	Read alongside handbook chapters 3 (remotes), 4 (economy), 6 (detection).
]]

local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Players = game:GetService("Players")

-- In your project: require(ReplicatedStorage.Packages.Aegis)
local Aegis = require(ReplicatedStorage.Packages.Aegis)
local V = Aegis.Validate

-- --- stand-in game services (replace with yours) ------------------------------
local PRICES: { [string]: number } = { sword = 50, shield = 75, potion = 10 }
local Economy = {
	balance = {} :: { [number]: number },
}
function Economy.get(player: Player): number
	return Economy.balance[player.UserId] or 0
end
function Economy.trySpend(player: Player, cost: number): boolean
	-- Decide and mutate with NO yield in between (handbook ch.4 re-entrancy).
	local have = Economy.get(player)
	if have < cost then
		return false
	end
	Economy.balance[player.UserId] = have - cost
	return true
end
local Inventory = {
	grant = function(_player: Player, _itemId: string, _qty: number) end,
}
-- -----------------------------------------------------------------------------

-- Start in OBSERVE-ONLY mode. Route every detection to your analytics so you can
-- calibrate before arming a response (handbook ch.6). Set kickAtScore later.
local aegis = Aegis.start({
	movement = true,
	kickAtScore = nil, -- e.g. 120 after you've read a week of logs
	onReport = function(player, kind, severity, details)
		-- Send to your logging/DataStore/analytics pipeline here.
		-- (Left as a print in the example.)
		print(`[detect] {player.Name} {kind}/{severity}`, details)
	end,
})

-- BuyItem: client sends INTENT (which item, how many). The server owns the price.
aegis:guardEvent(ReplicatedStorage.Remotes.BuyItem, {
	rate = { ratePerSecond = 4, burst = 6 },
	schema = {
		V.enum(PRICES), -- itemId must be a known key — not an arbitrary string
		V.number({ integer = true, min = 1, max = 99 }), -- quantity
	},
	onFire = function(player, itemId: string, quantity: number)
		-- Shape is guaranteed. Re-derive the cost server-side; never trust a
		-- client price. Spend atomically; grant only if the spend succeeded.
		local cost = PRICES[itemId] * quantity
		if Economy.trySpend(player, cost) then
			Inventory.grant(player, itemId, quantity)
		end
	end,
})

-- A RemoteFunction that returns server data: rate-limited, and it returns a safe
-- value (the shop catalog is public, so this is fine to expose).
aegis:guardFunction(ReplicatedStorage.Remotes.GetPrices, {
	rate = { ratePerSecond = 2, burst = 3 },
	schema = {}, -- no arguments
	rejectReturn = nil,
	onInvoke = function(_player)
		return PRICES
	end,
})

-- One-shot reward claim gated by a server-issued nonce. The server decides when
-- the precondition holds and hands out the token; the claim consumes it once and
-- re-checks the precondition anyway (handbook ch.4).
local function onRoundWon(player: Player)
	local token = aegis.nonce:issue(tostring(player.UserId), "roundReward")
	ReplicatedStorage.Remotes.RewardToken:FireClient(player, token)
end

aegis:guardEvent(ReplicatedStorage.Remotes.ClaimReward, {
	rate = { ratePerSecond = 2 },
	schema = { V.string({ maxLen = 128 }) }, -- the nonce token
	onFire = function(player, token: string)
		if not aegis.nonce:consume(tostring(player.UserId), "roundReward", token) then
			return -- replayed, expired, forged, or wrong subject
		end
		-- re-check the real precondition here before granting anything valuable
		Economy.balance[player.UserId] = Economy.get(player) + 100
	end,
})

-- Suppress the movement teleport check around a legitimate server teleport.
local function sendToArena(player: Player, destination: CFrame)
	aegis:allowTeleport(player)
	local character = player.Character
	if character then
		character:PivotTo(destination)
	end
end

-- Keep the example's unused stubs referenced so --!strict stays quiet.
Players.PlayerAdded:Connect(function(player)
	Economy.balance[player.UserId] = 0
	local _ = onRoundWon
	local _ = sendToArena
end)
