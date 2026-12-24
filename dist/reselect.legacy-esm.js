const runCacheSizeCheck = (cacheSize, funcName) => {
	let stack = void 0;
	try {
		throw new Error();
	} catch (e) {
		({stack} = e);
	}
	console.warn(`A function memoized with weakMapMemoize${funcName ? ` (\`${funcName}\`)` : ""} has seen over ${cacheSize} distinct values for the same primitive argument position.
Results keyed by primitive arguments are held strongly and are only released by \`clearCache()\`, so this cache will keep growing for as long as the function keeps seeing new values.
If it is called with ever-changing primitives (ids, offsets, timestamps), pass the \`maxSize\` option to bound the cache, switch to \`lruMemoize\`, or call \`.clearCache()\` at a suitable point.
See https://reselect.js.org/api/development-only-checks#cachesizecheck for details.`, { stack });
};
//#endregion
//#region src/devModeChecks/setGlobalDevModeChecks.ts
const globalDevModeChecks = {
	inputStabilityCheck: "once",
	identityFunctionCheck: "once",
	cacheSizeCheck: "once"
};
const setGlobalDevModeChecks = (devModeChecks) => {
	Object.assign(globalDevModeChecks, devModeChecks);
};
//#endregion
//#region src/weakMapMemoize.ts
const UNTERMINATED = 0;
const TERMINATED = 1;
function createCacheNode() {
	return {
		s: UNTERMINATED,
		v: void 0,
		o: null,
		p: null
	};
}
function getChild(node, arg) {
	if (typeof arg === "function" || typeof arg === "object" && arg !== null) {
		const objectCache = node.o;
		return objectCache === null ? void 0 : objectCache.get(arg);
	}
	const primitiveCache = node.p;
	return primitiveCache === null ? void 0 : primitiveCache.get(arg);
}
function weakMapMemoize(func, options = {}) {
	let fnNode = createCacheNode();
	const { resultEqualityCheck, maxSize } = options;
	const useGenerations = maxSize !== void 0;
	if (useGenerations && (!Number.isInteger(maxSize) || maxSize < 1)) throw new TypeError(`maxSize must be a positive integer, received: ${maxSize}`);
	let prevNode = null;
	let insertionCount = 0;
	let currentFirstNode;
	let previousFirstNode;
	let lastResult;
	let resultsCount = 0;
	let hasWarnedAboutCacheSize = false;
	function maybeFlipGenerations() {
		if (insertionCount >= maxSize) {
			prevNode = fnNode;
			fnNode = createCacheNode();
			insertionCount = 0;
		}
	}
	function memoized() {
		let cacheNode = fnNode;
		const { length } = arguments;
		for (let i = 0, l = length; i < l; i++) {
			const arg = arguments[i];
			if (typeof arg === "function" || typeof arg === "object" && arg !== null) {
				let objectCache = cacheNode.o;
				if (objectCache === null) cacheNode.o = objectCache = /* @__PURE__ */ new WeakMap();
				const objectNode = objectCache.get(arg);
				if (objectNode === void 0) {
					cacheNode = createCacheNode();
					objectCache.set(arg, cacheNode);
				} else cacheNode = objectNode;
			} else {
				let primitiveCache = cacheNode.p;
				if (primitiveCache === null) cacheNode.p = primitiveCache = /* @__PURE__ */ new Map();
				const primitiveNode = primitiveCache.get(arg);
				if (primitiveNode === void 0) {
					cacheNode = createCacheNode();
					primitiveCache.set(arg, cacheNode);
					if (process.env.NODE_ENV !== "production") {
						if (!useGenerations && primitiveCache.size > 1e3) {
							const { cacheSizeCheck } = globalDevModeChecks;
							if (cacheSizeCheck === "always" || cacheSizeCheck === "once" && !hasWarnedAboutCacheSize) {
								hasWarnedAboutCacheSize = true;
								runCacheSizeCheck(primitiveCache.size, func.name);
							}
						}
					}
				} else cacheNode = primitiveNode;
			}
		}
		if (cacheNode.s === TERMINATED) return cacheNode.v;
		insertionCount++;
		if (prevNode !== null) {
			let prevCacheNode = prevNode;
			for (let i = 0, l = length; i < l; i++) {
				const arg = arguments[i];
				let next;
				if (typeof arg === "function" || typeof arg === "object" && arg !== null) {
					const prevObjectCache = prevCacheNode.o;
					next = prevObjectCache !== null ? prevObjectCache.get(arg) : void 0;
				} else {
					const prevPrimitiveCache = prevCacheNode.p;
					next = prevPrimitiveCache !== null ? prevPrimitiveCache.get(arg) : void 0;
				}
				if (next === void 0) {
					prevCacheNode = null;
					break;
				}
				prevCacheNode = next;
			}
			if (prevCacheNode !== null && prevCacheNode.s === TERMINATED) {
				const promotedNode = cacheNode;
				promotedNode.s = TERMINATED;
				promotedNode.v = prevCacheNode.v;
				maybeFlipGenerations();
				return prevCacheNode.v;
			}
		}
		const terminatedNode = cacheNode;
		let result = func.apply(null, arguments);
		resultsCount++;
		if (resultEqualityCheck) {
			const firstNode = getChild(fnNode, arguments[0]);
			if (firstNode !== currentFirstNode) {
				previousFirstNode = currentFirstNode;
				currentFirstNode = firstNode;
			}
			let lastNode = previousFirstNode;
			for (let i = 1; i < length && lastNode !== void 0; i++) lastNode = getChild(lastNode, arguments[i]);
			const sameKeyResult = lastNode && lastNode.v;
			const computed = result;
			if (sameKeyResult != null && resultEqualityCheck(sameKeyResult, result)) result = sameKeyResult;
			else if (lastResult != null && lastResult !== sameKeyResult && resultEqualityCheck(lastResult, result)) result = lastResult;
			if (result !== computed) resultsCount--;
			lastResult = result;
		}
		terminatedNode.s = TERMINATED;
		terminatedNode.v = result;
		if (useGenerations) maybeFlipGenerations();
		return result;
	}
	memoized.clearCache = () => {
		fnNode = createCacheNode();
		prevNode = null;
		insertionCount = 0;
		currentFirstNode = previousFirstNode = lastResult = void 0;
		memoized.resetResultsCount();
		if (process.env.NODE_ENV !== "production") hasWarnedAboutCacheSize = false;
	};
	memoized.resultsCount = () => resultsCount;
	memoized.resetResultsCount = () => {
		resultsCount = 0;
	};
	return memoized;
}
//#endregion
//#region src/devModeChecks/identityFunctionCheck.ts
const runIdentityFunctionCheck = (resultFunc, inputSelectorsResults, outputSelectorResult) => {
	if (inputSelectorsResults.length === 1 && inputSelectorsResults[0] === outputSelectorResult) {
		let isInputSameAsOutput = false;
		try {
			const emptyObject = {};
			if (resultFunc(emptyObject) === emptyObject) isInputSameAsOutput = true;
		} catch (_unused) {}
		if (isInputSameAsOutput) {
			let stack = void 0;
			try {
				throw new Error();
			} catch (e) {
				({stack} = e);
			}
			console.warn("The result function returned its own inputs without modification. e.g\n`createSelector([state => state.todos], todos => todos)`\nThis could lead to inefficient memoization and unnecessary re-renders.\nEnsure transformation logic is in the result function, and extraction logic is in the input selectors.", { stack });
		}
	}
};
//#endregion
//#region \0@oxc-project+runtime@0.148.0/helpers/esm/typeof.js
function _typeof(o) {
	"@babel/helpers - typeof";
	return _typeof = "function" == typeof Symbol && "symbol" == typeof Symbol.iterator ? function(o) {
		return typeof o;
	} : function(o) {
		return o && "function" == typeof Symbol && o.constructor === Symbol && o !== Symbol.prototype ? "symbol" : typeof o;
	}, _typeof(o);
}
//#endregion
//#region \0@oxc-project+runtime@0.148.0/helpers/esm/toPrimitive.js
function toPrimitive(t, r) {
	if ("object" != _typeof(t) || !t) return t;
	var e = t[Symbol.toPrimitive];
	if (void 0 !== e) {
		var i = e.call(t, r || "default");
		if ("object" != _typeof(i)) return i;
		throw new TypeError("@@toPrimitive must return a primitive value.");
	}
	return ("string" === r ? String : Number)(t);
}
//#endregion
//#region \0@oxc-project+runtime@0.148.0/helpers/esm/toPropertyKey.js
function toPropertyKey(t) {
	var i = toPrimitive(t, "string");
	return "symbol" == _typeof(i) ? i : i + "";
}
//#endregion
//#region \0@oxc-project+runtime@0.148.0/helpers/esm/defineProperty.js
function _defineProperty(e, r, t) {
	return (r = toPropertyKey(r)) in e ? Object.defineProperty(e, r, {
		value: t,
		enumerable: !0,
		configurable: !0,
		writable: !0
	}) : e[r] = t, e;
}
//#endregion
//#region \0@oxc-project+runtime@0.148.0/helpers/esm/objectSpread2.js
function ownKeys(e, r) {
	var t = Object.keys(e);
	if (Object.getOwnPropertySymbols) {
		var o = Object.getOwnPropertySymbols(e);
		r && (o = o.filter(function(r) {
			return Object.getOwnPropertyDescriptor(e, r).enumerable;
		})), t.push.apply(t, o);
	}
	return t;
}
function _objectSpread2(e) {
	for (var r = 1; r < arguments.length; r++) {
		var t = null != arguments[r] ? arguments[r] : {};
		r % 2 ? ownKeys(Object(t), !0).forEach(function(r) {
			_defineProperty(e, r, t[r]);
		}) : Object.getOwnPropertyDescriptors ? Object.defineProperties(e, Object.getOwnPropertyDescriptors(t)) : ownKeys(Object(t)).forEach(function(r) {
			Object.defineProperty(e, r, Object.getOwnPropertyDescriptor(t, r));
		});
	}
	return e;
}
//#endregion
//#region src/devModeChecks/inputStabilityCheck.ts
const withoutResultEqualityCheck = (option) => {
	if (option === null || typeof option !== "object" || !("resultEqualityCheck" in option)) return option;
	const optionCopy = _objectSpread2({}, option);
	delete optionCopy.resultEqualityCheck;
	return optionCopy;
};
const runInputStabilityCheck = (inputSelectorResultsObject, options, inputSelectorArgs) => {
	const { memoize, memoizeOptions } = options;
	const { inputSelectorResults, inputSelectorResultsCopy } = inputSelectorResultsObject;
	const probeMemoizeOptions = [];
	const { length } = memoizeOptions;
	for (let i = 0; i < length; i++) probeMemoizeOptions.push(withoutResultEqualityCheck(memoizeOptions[i]));
	const createAnEmptyObject = memoize(() => ({}), ...probeMemoizeOptions);
	if (!(createAnEmptyObject.apply(null, inputSelectorResults) === createAnEmptyObject.apply(null, inputSelectorResultsCopy))) {
		let stack = void 0;
		try {
			throw new Error();
		} catch (e) {
			({stack} = e);
		}
		console.warn("An input selector returned a different result when passed same arguments.\nThis means your output selector will likely run more frequently than intended.\nAvoid returning a new reference inside your input selector, e.g.\n`createSelector([state => state.todos.map(todo => todo.id)], todoIds => todoIds.length)`", {
			arguments: inputSelectorArgs,
			firstInputs: inputSelectorResults,
			secondInputs: inputSelectorResultsCopy,
			stack
		});
	}
};
//#endregion
//#region src/utils.ts
function assertIsFunction(func, errorMessage = `expected a function, instead received ${typeof func}`) {
	if (typeof func !== "function") throw new TypeError(errorMessage);
}
function assertIsObject(object, errorMessage = `expected an object, instead received ${typeof object}`) {
	if (typeof object !== "object") throw new TypeError(errorMessage);
}
function assertIsArrayOfFunctions(array, errorMessage = `expected all items to be functions, instead received the following types: `) {
	if (!array.every((item) => typeof item === "function")) {
		const itemTypes = array.map((item) => typeof item === "function" ? `function ${item.name || "unnamed"}()` : typeof item).join(", ");
		throw new TypeError(`${errorMessage}[${itemTypes}]`);
	}
}
const ensureIsArray = (item) => {
	return Array.isArray(item) ? item : [item];
};
function getDependencies(createSelectorArgs) {
	const dependencies = Array.isArray(createSelectorArgs[0]) ? createSelectorArgs[0] : createSelectorArgs;
	assertIsArrayOfFunctions(dependencies, `createSelector expects all input-selectors to be functions, but received the following types: `);
	return dependencies;
}
function collectInputSelectorResults(dependencies, inputSelectorArgs) {
	const { length } = dependencies;
	const inputSelectorResults = new Array(length);
	for (let i = 0; i < length; i++) inputSelectorResults[i] = dependencies[i].apply(null, inputSelectorArgs);
	return inputSelectorResults;
}
//#endregion
//#region src/createSelectorCreator.ts
function createSelectorCreator(memoizeOrOptions, ...memoizeOptionsFromArgs) {
	const createSelectorCreatorOptions = typeof memoizeOrOptions === "function" ? {
		memoize: memoizeOrOptions,
		memoizeOptions: memoizeOptionsFromArgs
	} : memoizeOrOptions;
	const createSelector = (...createSelectorArgs) => {
		let recomputations = 0;
		let dependencyRecomputations = 0;
		let lastResult;
		let directlyPassedOptions = {};
		let resultFunc = createSelectorArgs.pop();
		if (resultFunc === void 0 && createSelectorArgs.length === 2 && Array.isArray(createSelectorArgs[0])) resultFunc = createSelectorArgs.pop();
		else if (typeof resultFunc === "object") {
			directlyPassedOptions = resultFunc;
			resultFunc = createSelectorArgs.pop();
		}
		assertIsFunction(resultFunc, `createSelector expects an output function after the inputs, but received: [${typeof resultFunc}]`);
		const combinedOptions = _objectSpread2(_objectSpread2({}, createSelectorCreatorOptions), directlyPassedOptions);
		const { memoize, memoizeOptions = [], argsMemoize = weakMapMemoize, argsMemoizeOptions = [] } = combinedOptions;
		const finalMemoizeOptions = ensureIsArray(memoizeOptions);
		const finalArgsMemoizeOptions = ensureIsArray(argsMemoizeOptions);
		const dependencies = getDependencies(createSelectorArgs);
		const memoizedResultFunc = memoize(function recomputationWrapper() {
			recomputations++;
			return resultFunc.apply(null, arguments);
		}, ...finalMemoizeOptions);
		let firstRun = true;
		const { devModeChecks } = combinedOptions;
		const selector = argsMemoize(function dependenciesChecker() {
			dependencyRecomputations++;
			const { length } = dependencies;
			const inputSelectorResults = new Array(length);
			for (let i = 0; i < length; i++) inputSelectorResults[i] = dependencies[i].apply(null, arguments);
			lastResult = memoizedResultFunc.apply(null, inputSelectorResults);
			if ((firstRun || devModeChecks !== void 0 || globalDevModeChecks.identityFunctionCheck === "always" || globalDevModeChecks.inputStabilityCheck === "always") && process.env.NODE_ENV !== "production") {
				const identityFunctionCheck = devModeChecks !== void 0 && Object.prototype.hasOwnProperty.call(devModeChecks, "identityFunctionCheck") ? devModeChecks.identityFunctionCheck : globalDevModeChecks.identityFunctionCheck;
				const inputStabilityCheck = devModeChecks !== void 0 && Object.prototype.hasOwnProperty.call(devModeChecks, "inputStabilityCheck") ? devModeChecks.inputStabilityCheck : globalDevModeChecks.inputStabilityCheck;
				if (identityFunctionCheck === "always" || identityFunctionCheck === "once" && firstRun) runIdentityFunctionCheck(resultFunc, inputSelectorResults, lastResult);
				if (inputStabilityCheck === "always" || inputStabilityCheck === "once" && firstRun) {
					const inputSelectorResultsCopy = collectInputSelectorResults(dependencies, arguments);
					runInputStabilityCheck({
						inputSelectorResults,
						inputSelectorResultsCopy
					}, {
						memoize,
						memoizeOptions: finalMemoizeOptions
					}, arguments);
				}
			}
			firstRun = false;
			return lastResult;
		}, ...finalArgsMemoizeOptions);
		return Object.assign(selector, {
			resultFunc,
			memoizedResultFunc,
			dependencies,
			dependencyRecomputations: () => dependencyRecomputations,
			resetDependencyRecomputations: () => {
				dependencyRecomputations = 0;
			},
			lastResult: () => lastResult,
			recomputations: () => recomputations,
			resetRecomputations: () => {
				recomputations = 0;
			},
			memoize,
			argsMemoize
		});
	};
	Object.assign(createSelector, { withTypes: () => createSelector });
	return createSelector;
}
const createSelector = /* #__PURE__ */ createSelectorCreator(weakMapMemoize);
//#endregion
//#region src/createStructuredSelector.ts
const createStructuredSelector = /* @__PURE__ */ Object.assign((inputSelectorsObject, selectorCreator = createSelector) => {
	assertIsObject(inputSelectorsObject, `createStructuredSelector expects first argument to be an object where each property is a selector, instead received a ${typeof inputSelectorsObject}`);
	const inputSelectorKeys = Object.keys(inputSelectorsObject);
	return selectorCreator(inputSelectorKeys.map((key) => inputSelectorsObject[key]), (...inputSelectorResults) => {
		const composition = {};
		for (let i = 0; i < inputSelectorResults.length; i++) composition[inputSelectorKeys[i]] = inputSelectorResults[i];
		return composition;
	});
}, { withTypes: () => createStructuredSelector });
//#endregion
//#region src/lruMemoize.ts
const referenceEqualityCheck = (a, b) => a === b;
function lruMemoize(func, equalityCheckOrOptions) {
	const { equalityCheck = referenceEqualityCheck, maxSize = 1, resultEqualityCheck } = typeof equalityCheckOrOptions === "object" ? equalityCheckOrOptions : { equalityCheck: equalityCheckOrOptions };
	let resultsCount = 0;
	let entries = [];
	function memoized() {
		const { length } = arguments;
		const current = entries;
		const size = current.length;
		const newest = current[0];
		if (newest !== void 0 && newest.key.length === length) {
			const { key } = newest;
			let i = 0;
			while (i < length && equalityCheck(key[i], arguments[i])) i++;
			if (i === length) return newest.value;
		}
		for (let j = 1; j < size; j++) {
			const entry = current[j];
			const { key } = entry;
			if (key.length === length) {
				let i = 0;
				while (i < length && equalityCheck(key[i], arguments[i])) i++;
				if (i === length) {
					for (; j > 0; j--) current[j] = current[j - 1];
					current[0] = entry;
					return entry.value;
				}
			}
		}
		const args = new Array(length);
		for (let i = 0; i < length; i++) args[i] = arguments[i];
		let value = func.apply(null, arguments);
		resultsCount++;
		if (resultEqualityCheck) {
			const latest = entries;
			const latestSize = latest.length;
			for (let j = 0; j < latestSize; j++) if (resultEqualityCheck(latest[j].value, value)) {
				value = latest[j].value;
				resultsCount !== 0 && resultsCount--;
				break;
			}
		}
		const target = entries;
		let i = target.length;
		if (i && !(i + 1 <= maxSize)) i--;
		for (; i > 0; i--) target[i] = target[i - 1];
		target[0] = {
			key: args,
			value
		};
		return value;
	}
	memoized.clearCache = () => {
		entries = [];
		memoized.resetResultsCount();
	};
	memoized.resultsCount = () => resultsCount;
	memoized.resetResultsCount = () => {
		resultsCount = 0;
	};
	return memoized;
}
//#endregion
export { createSelector, createSelectorCreator, createStructuredSelector, lruMemoize, referenceEqualityCheck, setGlobalDevModeChecks, weakMapMemoize };

//# sourceMappingURL=reselect.legacy-esm.js.map