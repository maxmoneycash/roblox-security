local Players = game:GetService("Players")
local Remotes = game:GetService("ReplicatedStorage").Remotes
local Plots = {}
local Admins = { [1] = true }

-- client names the Instance to hurt
Remotes.Damage.OnServerEvent:Connect(function(player, target, dmg)
	if typeof(dmg) ~= "number" then return end
	target.Humanoid:TakeDamage(math.clamp(dmg, 0, 50)) --> AE013
end)

-- client names the Instance to delete
Remotes.Delete.OnServerEvent:Connect(function(player, part)
	part:Destroy() --> AE013
end)

-- property write on a client-supplied Instance
Remotes.Paint.OnServerEvent:Connect(function(player, part, color)
	if typeof(color) ~= "Color3" then return end
	part.Color = color --> AE013
end)

-- ownership checked: clean
Remotes.DeleteOwned.OnServerEvent:Connect(function(player, part)
	if typeof(part) ~= "Instance" or not part:IsDescendantOf(Plots[player]) then return end
	part:Destroy()
end)

-- client picks which player to act on
Remotes.Kick.OnServerEvent:Connect(function(player, targetName)
	local target = Players:FindFirstChild(targetName)
	if target then
		target:Kick("removed") --> AE014
	end
end)

-- caller is authorized first: clean
Remotes.AdminKick.OnServerEvent:Connect(function(player, targetName)
	if not Admins[player.UserId] then return end
	local target = Players:FindFirstChild(targetName)
	if target then
		target:Kick("removed")
	end
end)

-- client chooses the class to create
Remotes.Make.OnServerEvent:Connect(function(player, className)
	local thing = Instance.new(className) --> AE001
	thing.Parent = workspace
end)
