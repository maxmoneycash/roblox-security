-- The fixed version: validated via Aegis.RemoteGuard.
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Aegis = require(ReplicatedStorage.Packages.Aegis)
local aegis = Aegis.start({})

aegis:guardEvent(ReplicatedStorage.Remotes.GrantReward, {
	rate = { ratePerSecond = 2, burst = 3 },
	schema = { Aegis.Validate.string({ maxLen = 32 }) },
	onFire = function(player, rewardId)
		-- rewardId is a validated short string; the SERVER decides the amount.
		local amount = assert(RewardTable[rewardId], "unknown reward")
		Economy:Grant(player, amount)
	end,
})
