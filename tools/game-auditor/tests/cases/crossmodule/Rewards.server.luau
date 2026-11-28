local Remotes = game:GetService("ReplicatedStorage").Remotes
local Wallet = require(script.Parent.Wallet)

-- the sink is in another module
Remotes.Reward.OnServerEvent:Connect(function(player, amount)
	Wallet.add(player, amount)
end)

-- that module validates: clean
Remotes.RewardSafe.OnServerEvent:Connect(function(player, amount)
	Wallet.addChecked(player, amount)
end)
