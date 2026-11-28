local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Remotes = ReplicatedStorage.Remotes
local Shop = require(script.Parent.ShopData)

-- direct currency write from a client number
Remotes.GiveCash.OnServerEvent:Connect(function(player, amount)
	player.leaderstats.Cash.Value += amount --> AE001
end)

-- a type annotation is not a runtime check
Remotes.SetLevel.OnServerEvent:Connect(function(player: Player, level: number)
	player.leaderstats.Level.Value = level --> AE001
end)

-- reject-style range guard: NaN is never rejected
Remotes.Buy.OnServerEvent:Connect(function(player, itemId, qty)
	local item = Shop.Items[itemId]
	if not item then return end
	if typeof(qty) ~= "number" or qty <= 0 or qty > 99 then return end
	player.leaderstats.Coins.Value -= item.Price * qty --> AE012
end)

-- same handler with NaN excluded: clean
Remotes.BuySafe.OnServerEvent:Connect(function(player, itemId, qty)
	local item = Shop.Items[itemId]
	if not item then return end
	if typeof(qty) ~= "number" or qty ~= qty or qty <= 0 or qty > 99 then return end
	player.leaderstats.Coins.Value -= item.Price * qty
end)

-- integer check also excludes NaN: clean
Remotes.BuyInt.OnServerEvent:Connect(function(player, itemId, qty)
	local item = Shop.Items[itemId]
	if not item then return end
	if typeof(qty) ~= "number" or math.floor(qty) ~= qty or qty < 1 or qty > 99 then return end
	player.leaderstats.Coins.Value -= item.Price * qty
end)

-- accept-style guard: NaN fails the condition, so it is clean
Remotes.BuyAccept.OnServerEvent:Connect(function(player, itemId, qty)
	local item = Shop.Items[itemId]
	if item and typeof(qty) == "number" and qty > 0 and qty <= 99 then
		player.leaderstats.Coins.Value -= item.Price * qty
	end
end)

-- a field of a client table is unchecked even if the table is type-checked
Remotes.Donate.OnServerEvent:Connect(function(player, data)
	if typeof(data) ~= "table" then return end
	player.leaderstats.Cash.Value -= data.amount --> AE001
end)

-- field checked: clean
Remotes.DonateSafe.OnServerEvent:Connect(function(player, data)
	if typeof(data) ~= "table" then return end
	if typeof(data.amount) ~= "number" or data.amount ~= data.amount then return end
	if data.amount < 1 or data.amount > 500 then return end
	player.leaderstats.Cash.Value -= data.amount
end)

-- varargs are client data too
Remotes.Legacy.OnServerEvent:Connect(function(player, ...)
	local kind, value = ...
	player.leaderstats.Gems.Value = value --> AE001
end)
