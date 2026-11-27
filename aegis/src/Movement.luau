--!strict
--[[
	Aegis.Movement — the server-side Heartbeat loop that samples each player's
	character and feeds MovementMath. See MovementMath.luau for the honest note on
	what server-side movement validation can and cannot prove.

	Usage:
		local movement = Movement.new({ detections = detections })
		movement:start()
		-- before you legitimately teleport a player:
		movement:allowTeleport(player)
		player.Character:PivotTo(destination)

	Everything is configurable; the defaults are tuned to be quiet on a normal
	game (generous speed allowance, teleport threshold well above a dash) so you
	can run it in observe-only mode and read real logs before arming responses.
]]

local Players = game:GetService("Players")
local RunService = game:GetService("RunService")

local MovementMath = require(script.Parent.MovementMath)

type DetectionsLike = {
	report: (self: any, player: any, kind: string, severity: string, details: { [string]: any }?) -> (),
}

local Movement = {}
Movement.__index = Movement

export type Options = {
	detections: DetectionsLike?,
	intervalSeconds: number?, -- how often to sample (default 0.4s)
	speedTolerance: number?, -- default 1.35
	speedBuffer: number?, -- default 8 studs/s
	teleportStuds: number?, -- default 70
	verticalRiseBuffer: number?, -- default 6 studs/sample
	flightStreak: number?, -- consecutive rising samples before flagging (default 4)
	isExempt: ((player: Player) -> boolean)?, -- whitelist hook (minigames, spectate, etc.)
}

type State = {
	lastPos: Vector3?,
	flightStreak: number,
	allowTeleport: boolean,
}

export type Movement = typeof(setmetatable(
	{} :: {
		detections: DetectionsLike?,
		interval: number,
		config: MovementMath.Config,
		flightStreakNeeded: number,
		isExempt: (player: Player) -> boolean,
		states: { [Player]: State },
		_accum: number,
		_connections: { RBXScriptConnection },
	},
	Movement
))

function Movement.new(options: Options?): Movement
	local o = options or {}
	return setmetatable({
		detections = o.detections,
		interval = o.intervalSeconds or 0.4,
		config = {
			speedTolerance = o.speedTolerance or 1.35,
			speedBuffer = o.speedBuffer or 8,
			teleportStuds = o.teleportStuds or 70,
			verticalRiseBuffer = o.verticalRiseBuffer or 6,
		},
		flightStreakNeeded = o.flightStreak or 4,
		isExempt = o.isExempt or function()
			return false
		end,
		states = {},
		_accum = 0,
		_connections = {},
	}, Movement)
end

local function stateFor(self: Movement, player: Player): State
	local s = self.states[player]
	if not s then
		s = { lastPos = nil, flightStreak = 0, allowTeleport = false }
		self.states[player] = s
	end
	return s
end

-- Suppress the next teleport-sized jump for this player. Call immediately before
-- a legitimate server-driven teleport (pads, round starts, spectate warps).
function Movement.allowTeleport(self: Movement, player: Player)
	stateFor(self, player).allowTeleport = true
end

local function sampleOne(self: Movement, player: Player, dt: number)
	local state = stateFor(self, player)
	local character = player.Character
	local root = character and character:FindFirstChild("HumanoidRootPart") :: BasePart?
	local humanoid = character and character:FindFirstChildOfClass("Humanoid")
	if not root or not humanoid then
		state.lastPos = nil -- character gone/respawning; avoid a spawn spike
		return
	end

	local pos = root.Position
	local last = state.lastPos
	state.lastPos = pos

	-- First sample after spawn, or while exempt: establish a baseline, no check.
	if last == nil or self.isExempt(player) then
		state.flightStreak = 0
		return
	end

	local horizontal = (Vector3.new(pos.X, 0, pos.Z) - Vector3.new(last.X, 0, last.Z)).Magnitude
	local sample: MovementMath.Sample = {
		dt = dt,
		horizontalDistance = horizontal,
		verticalDelta = pos.Y - last.Y,
		walkSpeed = humanoid.WalkSpeed,
		airborne = humanoid.FloorMaterial == Enum.Material.Air,
		humanoidState = humanoid:GetState().Name,
		sitting = humanoid.Sit,
		teleportAllowed = state.allowTeleport,
	}
	state.allowTeleport = false -- consume the one-shot

	local findings, rising = MovementMath.evaluate(sample, self.config)
	for _, finding in findings do
		if self.detections then
			self.detections:report(player, finding.kind, finding.severity :: any, finding.details)
		end
	end

	if rising then
		state.flightStreak += 1
		local flight = MovementMath.flightFinding(state.flightStreak, self.flightStreakNeeded)
		if flight then
			if self.detections then
				self.detections:report(player, flight.kind, flight.severity :: any, flight.details)
			end
			state.flightStreak = 0 -- reset so we don't spam; decay keeps the pressure
		end
	else
		state.flightStreak = 0
	end
end

function Movement.start(self: Movement)
	table.insert(
		self._connections,
		Players.PlayerRemoving:Connect(function(player)
			self.states[player] = nil
		end)
	)

	table.insert(
		self._connections,
		RunService.Heartbeat:Connect(function(dt)
			self._accum += dt
			if self._accum < self.interval then
				return
			end
			local elapsed = self._accum
			self._accum = 0
			for _, player in Players:GetPlayers() do
				sampleOne(self, player, elapsed)
			end
		end)
	)
end

function Movement.stop(self: Movement)
	for _, c in self._connections do
		c:Disconnect()
	end
	table.clear(self._connections)
	table.clear(self.states)
end

return Movement
