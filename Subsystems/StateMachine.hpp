// this is the state machine tool
// Notice that although these tools are separated in different files
// the version is all the same

#pragma once

#include <expected>
#include <type_traits>
#include <functional>
#include <any>
#include <string>
#include <map>
#include <vector>
#include <tuple>
#include <unordered_map>
#include <memory>
#include <algorithm>

#include "VersionInfo.h"

using event_type_General = std::function<void()>;

namespace Aegis_stateMachine{


    template<typename State, typename Events>
    class StateMachine{
    private:
        // stores the current state
        std::vector<State> state_set;
        State current_state;

        using transition_rule = std::tuple<Events, State, event_type_General, State>;
        std::vector<transition_rule> registry;

    public:

        explicit StateMachine(const State& state): current_state(state){};
        ~StateMachine(){};

        const State& Current_State() const noexcept {
            return current_state;
        }

        std::expected<void, std::string> Store_State(const State& current_state_input) {
            current_state = current_state_input;
            return {};
        }

        void Register_Rules_With_Events(const State& state, event_type_General action, Events event, const State& next_state) {
            auto it = std::find(state_set.begin(), state_set.end(), state);
            if (it == state_set.end()) {
                state_set.emplace_back(state);
            }

            // Keyed by (State, Events): update existing rule for the same pair or append new rule.
            for (auto& existing : registry) {
                if (std::get<1>(existing) == state && std::get<0>(existing) == event) {
                    existing = transition_rule(std::move(event), state, std::move(action), next_state);
                    return;
                }
            }
            registry.emplace_back(std::move(event), state, std::move(action), next_state);
        }

        std::expected<void, std::string> Transition(const State& state, const Events& event) {
            if (state != current_state) {
                return std::unexpected<std::string>("State Rule Not Found");
            }

            for (const auto& rule : registry) {
                if (std::get<1>(rule) == state && std::get<0>(rule) == event) {
                    event_type_General ongoing_action = std::get<2>(rule);
                    State next_state = std::get<3>(rule);
                    if (ongoing_action) {
                        ongoing_action();
                    }
                    current_state = std::move(next_state);
                    return {};
                }
            }
            return std::unexpected<std::string>("State Rule Not Found");
        }

        // Backwards-compatible overload: transitions on the first registered rule for `state`.
        std::expected<void, std::string> Transition(const State& state) {
            if (state != current_state) {
                return std::unexpected<std::string>("State Rule Not Found");
            }

            for (const auto& rule : registry) {
                if (std::get<1>(rule) == state) {
                    event_type_General ongoing_action = std::get<2>(rule);
                    State next_state = std::get<3>(rule);
                    if (ongoing_action) {
                        ongoing_action();
                    }
                    current_state = std::move(next_state);
                    return {};
                }
            }
            return std::unexpected<std::string>("State Rule Not Found");
        }
    };
}
