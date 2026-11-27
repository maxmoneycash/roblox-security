-- INTENTIONALLY VULNERABLE fixture for game-auditor. Do not ship this.
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local remote = ReplicatedStorage.Remotes.GiveCash

remote.OnServerEvent:Connect(function(player, amount)
	-- No validation at all: client controls `amount`.
	local leaderstats = player:FindFirstChild("leaderstats")
	leaderstats.Cash.Value = leaderstats.Cash.Value + amount
end)

local code = ReplicatedStorage.Config.Snippet.Value
loadstring(code)()

print(game.Players.LocalPlayer) -- LocalPlayer in a server script
