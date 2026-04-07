from abc import ABC, abstractmethod


class Action(ABC):
    action_type: str = ""

    @abstractmethod
    async def validate(self, params: dict, context: dict) -> bool:
        ...

    @abstractmethod
    async def execute(self, params: dict, context: dict) -> dict:
        ...

    async def rollback(self, params: dict, context: dict) -> None:
        pass


ACTION_REGISTRY: dict[str, type[Action]] = {}


def register_action(cls: type[Action]) -> type[Action]:
    ACTION_REGISTRY[cls.action_type] = cls
    return cls
