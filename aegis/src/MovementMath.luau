--!strict
--[[
	Aegis.MovementMath — the pure, engine-free core of movement validation.

	Kept separate from Movement.luau (which owns the Heartbeat loop and reads
	Instances) so the actual decision logic can be unit-tested deterministically.

	THE THING TO UNDERSTAND (and that most anti-exploits never say out loud):
	By default a player's own character is simulated on THEIR client and the
	result is replicated to the server — the client has network ownership of its
	character. So the position the server reads is the position the client CHOSE
	to report. That is exactly why a server-side speed/teleport check works at
	all: a naive speed hack reports an impossible position and the server sees it.

	It is also why these checks are a cost, not a wall. An exploiter who moves
	illegitimately but keeps each reported sample under the thresholds (a slow
	fly, a sub-threshold glide) will not trip a magnitude check. The honest
	mitigations are: keep thresholds tight, accumulate evidence over time (see
	Detections), and for anything that matters make the SERVER authoritative over
	the outcome (hit registration, pickups, currency) rather than trusting that
	the character was where the client said. Movement checks catch the loud,
	common cheats and raise the bar for the rest.
]]

local MovementMath = {}

export type Config = {
	speedTolerance: number, -- multiplier on WalkSpeed allowed (e.g. 1.35)
	speedBuffer: number, -- flat studs/s added on top (latency/animation slop)
	teleportStuds: number, -- single-sample horizontal jump treated as a teleport
	verticalRiseBuffer: number, -- studs of upward gain per sample that looks like flight
}

export type Severity = "info" | "low" | "medium" | "high" | "critical"

export type Finding = {
	kind: string,
	severity: Severity,
	details: { [string]: any },
}

export type Sample = {
	dt: number, -- seconds since previous sample (> 0)
	horizontalDistance: number, -- studs moved on the XZ plane since last sample
	verticalDelta: number, -- signed Y change since last sample
	walkSpeed: number, -- current Humanoid.WalkSpeed
	airborne: boolean, -- FloorMaterial == Air
	humanoidState: string, -- Enum.HumanoidStateType.Name
	sitting: boolean, -- Humanoid.Sit or in a VehicleSeat
	teleportAllowed: boolean, -- dev suppressed the next teleport for this player
}

-- Evaluate one movement sample. Returns the findings for this sample plus
-- whether the player looked like they were airborne-and-rising (the caller
-- accumulates that into a flight streak, since one rising sample is just a jump).
function MovementMath.evaluate(sample: Sample, config: Config): ({ Finding }, boolean)
	local findings: { Finding } = {}

	-- A seated player is driven by the seat/vehicle, not WalkSpeed. Skip.
	if sample.sitting then
		return findings, false
	end

	-- Teleport: a single-sample horizontal jump beyond teleportStuds. This is
	-- checked on raw distance (not speed) because a teleport is instantaneous and
	-- dt-independent. Suppressed if the developer announced a legit teleport.
	if sample.horizontalDistance > config.teleportStuds then
		if not sample.teleportAllowed then
			table.insert(findings, {
				kind = "teleport",
				severity = "high",
				details = { distance = sample.horizontalDistance, threshold = config.teleportStuds },
			})
		end
		-- Either way, a teleport sample's speed reading is meaningless; stop here.
		return findings, false
	end

	-- Speed: compare reported horizontal speed to the allowance. The allowance is
	-- generous on purpose (tolerance * WalkSpeed + flat buffer) because latency,
	-- animation root motion, and conveyor/platform contributions all legitimately
	-- push the sampled speed above the nominal WalkSpeed.
	if sample.dt > 0 then
		local speed = sample.horizontalDistance / sample.dt
		local allowed = sample.walkSpeed * config.speedTolerance + config.speedBuffer
		if speed > allowed then
			local ratio = speed / math.max(allowed, 1)
			-- Scale severity with how far over the line they are. 1.0-1.5x is a
			-- blip (often lag); >2.5x is not plausibly latency.
			local severity: Severity = if ratio > 2.5 then "high" elseif ratio > 1.5 then "medium" else "low"
			table.insert(findings, {
				kind = "speed",
				severity = severity,
				details = {
					speed = math.floor(speed),
					allowed = math.floor(allowed),
					walkSpeed = sample.walkSpeed,
				},
			})
		end
	end

	-- Flight signal (not yet a finding): airborne, gaining height, and NOT in a
	-- state that legitimately rises (Jumping/Freefall covers a normal jump arc).
	-- One such sample is a jump; the caller only flags a sustained streak.
	local state = sample.humanoidState
	local risingUnexpectedly = sample.airborne
		and sample.verticalDelta > config.verticalRiseBuffer
		and state ~= "Jumping"
		and state ~= "Freefall"

	return findings, risingUnexpectedly
end

-- Given a flight streak length, decide whether it warrants a finding. Kept here
-- so the threshold logic is testable too.
function MovementMath.flightFinding(streak: number, requiredStreak: number): Finding?
	if streak >= requiredStreak then
		return {
			kind = "flight",
			severity = "medium",
			details = { streak = streak },
		}
	end
	return nil
end

return MovementMath
