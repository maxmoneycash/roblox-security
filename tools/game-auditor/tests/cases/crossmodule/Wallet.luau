local Wallet = {}

function Wallet.add(player, amount)
	player.leaderstats.Coins.Value += amount --> AE001
end

function Wallet.addChecked(player, amount)
	if typeof(amount) ~= "number" or amount ~= amount or amount < 0 or amount > 100 then
		return
	end
	player.leaderstats.Coins.Value += amount
end

return Wallet
